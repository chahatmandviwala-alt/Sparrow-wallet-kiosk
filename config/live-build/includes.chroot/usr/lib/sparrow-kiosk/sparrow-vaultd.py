#!/usr/bin/env python3
"""Sparrow Wallet Kiosk — Privilege-Separated LUKS2 Vault & Power Daemon.

Runs as root under systemd (sparrow-vaultd.service) and listens on a private
Unix domain socket (/run/sparrow-vault/vaultd.sock, 0660 root:kiosk).

Security invariants enforced by this daemon:
  1. Never scans or touches any block device other than the verified USB disk
     that booted /run/live/medium.
  2. Never mounts anything anywhere other than /home/kiosk/wallet.
  3. Always mounts persistent vaults with nodev,nosuid,noexec,noatime,errors=remount-ro
     and enforces ownership kiosk:kiosk with mode 0700.
  4. Never passes LUKS passphrases via command-line arguments or temp files;
     passphrases are piped strictly via stdin to cryptsetup.
  5. Gracefully stops Sparrow, flushes buffers, unmounts /home/kiosk/wallet,
     and runs `cryptsetup close` before Lock, Reboot, or Shutdown.
"""

from __future__ import annotations

import errno
import grp
import json
import logging
import os
import pwd
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

# Constants
SOCKET_DIR = Path("/run/sparrow-vault")
SOCKET_PATH = SOCKET_DIR / "vaultd.sock"
LIVE_MEDIUM_PATH = Path("/run/live/medium")
WALLET_DIR = Path("/home/kiosk/wallet")
SPARROW_CONFIG_DIR = Path("/home/kiosk/.sparrow")
KIOSK_USER = "kiosk"
VAULT_LUKS_LABEL = "SPARROW_WALLET"
VAULT_LUKS_SUBSYSTEM = "sparrow-kiosk-wallet"
VAULT_MAPPER_NAME = "sparrow-wallet"
VAULT_MAPPER_DEV = Path("/dev/mapper") / VAULT_MAPPER_NAME
MIN_PASSPHRASE_LEN = 12
MIN_FREE_SPACE_MB = 64
SECTOR_SIZE = 512
ALIGN_SECTORS = 2048  # 1 MiB alignment
MAX_REQUEST_BYTES = 4096
SOCKET_BACKLOG = 64
MAX_CONCURRENT_CONNS = 32

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [sparrow-vaultd] %(levelname)s: %(message)s",
)
log = logging.getLogger("sparrow-vaultd")


class VaultError(Exception):
    """Domain error returned cleanly to the kiosk UI."""


def run_cmd(
    args: list[str],
    *,
    input_bytes: bytes | None = None,
    check: bool = True,
    timeout: int = 120,
) -> subprocess.CompletedProcess[bytes]:
    """Run an external system command safely without a shell."""
    res = subprocess.run(
        args,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    if check and res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip()
        raise VaultError(f"Command {args[0]} failed (rc={res.returncode}): {err}")
    return res


def get_kiosk_ids() -> tuple[int, int]:
    pw = pwd.getpwnam(KIOSK_USER)
    return pw.pw_uid, pw.pw_gid


def _unescape_mountinfo(field: str) -> str:
    return (
        field.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
    )


def get_mount_info(path: Path) -> tuple[bool, str | None, str | None]:
    """Return (is_mounted, fstype, source) for an exact mountpoint via /proc/self/mountinfo."""
    target = os.path.normpath(str(path))
    try:
        text = Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="replace")
    except OSError:
        mounted = False
        try:
            mounted = run_cmd(["mountpoint", "-q", target], check=False, timeout=10).returncode == 0
        except Exception:
            return False, None, None
        if not mounted:
            return False, None, None
        fs_res = run_cmd(["findmnt", "-n", "-o", "FSTYPE", "--target", target], check=False, timeout=10)
        src_res = run_cmd(["findmnt", "-n", "-o", "SOURCE", target], check=False, timeout=10)
        fstype = fs_res.stdout.decode("utf-8", errors="replace").strip() if fs_res.returncode == 0 else None
        src = src_res.stdout.decode("utf-8", errors="replace").strip() if src_res.returncode == 0 else None
        return True, fstype or None, src or None

    matched: tuple[bool, str | None, str | None] = (False, None, None)
    for line in text.splitlines():
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        left_parts = left.split()
        right_parts = right.split()
        if len(left_parts) < 5 or len(right_parts) < 2:
            continue
        mp = _unescape_mountinfo(left_parts[4])
        if mp == target:
            fstype = _unescape_mountinfo(right_parts[0])
            source = _unescape_mountinfo(right_parts[1])
            matched = (True, fstype or None, source or None)
    return matched


def is_mountpoint(path: Path) -> bool:
    """Return True if path is an active mountpoint."""
    mounted, _fstype, _src = get_mount_info(path)
    return mounted


def get_mount_fstype(path: Path) -> str | None:
    mounted, fstype, _src = get_mount_info(path)
    return fstype if mounted else None


def get_mount_source(path: Path) -> str | None:
    mounted, _fstype, src = get_mount_info(path)
    return src if mounted else None


def is_usb_block_disk(disk_name: str, sys_block_root: Path = Path("/sys/block")) -> bool:
    """Verify the parent block disk is physically attached via USB."""
    dev_link = sys_block_root / disk_name / "device"
    try:
        resolved = str(dev_link.resolve())
    except OSError:
        return False
    # Typical sysfs path for USB storage: /sys/devices/pci.../usb2/2-1/2-1:1.0/host.../target.../sdX
    return "/usb" in resolved


BOOT_USB_DISK_FILE = Path("/run/sparrow-kiosk/boot-usb-disk")


def resolve_boot_usb_disk(
    live_medium: Path = LIVE_MEDIUM_PATH,
    sys_class_block: Path = Path("/sys/class/block"),
    sys_block_root: Path = Path("/sys/block"),
    boot_usb_disk_file: Path = BOOT_USB_DISK_FILE,
) -> str | None:
    """Resolve the exact parent block device (e.g. '/dev/sda') of the boot USB.

    Supports both direct live mounts (/run/live/medium on /dev/sdX*) and
    toram=filesystem.squashfs boots (where sparrow-usb-lockdown.service recorded
    the verified SPARROW_KIOSK USB disk in /run/sparrow-kiosk/boot-usb-disk).
    """
    src = get_mount_source(live_medium)
    if src and src.startswith("/dev/"):
        dev_name = Path(src).name
        part_sys = sys_class_block / dev_name
        if part_sys.exists():
            try:
                resolved = part_sys.resolve()
                disk_name = resolved.parent.name if (resolved / "partition").exists() else resolved.name
                if disk_name.startswith("sd") and is_usb_block_disk(disk_name, sys_block_root=sys_block_root):
                    return f"/dev/{disk_name}"
                log.warning("Boot disk %s is not a USB sd* disk; refusing persistence", disk_name)
                return None
            except OSError:
                return None

    # toram mode: /run/live/medium is tmpfs; read verified USB disk recorded at early boot
    if boot_usb_disk_file.is_file():
        disk_name = boot_usb_disk_file.read_text(encoding="utf-8", errors="ignore").strip()
        if (
            disk_name
            and disk_name != "NONE"
            and disk_name.startswith("sd")
            and is_usb_block_disk(disk_name, sys_block_root=sys_block_root)
        ):
            return f"/dev/{disk_name}"

    return None


def list_disk_partitions(disk_path: str, sys_block_root: Path = Path("/sys/block")) -> list[str]:
    """Return sorted partition device paths belonging STRICTLY to disk_path."""
    disk_name = Path(disk_path).name
    disk_sys = sys_block_root / disk_name
    if not disk_sys.is_dir():
        return []
    parts: list[str] = []
    for child in sorted(disk_sys.iterdir()):
        if child.name.startswith(disk_name) and (child / "partition").exists():
            parts.append(f"/dev/{child.name}")
    return parts


def find_vault_partition(boot_disk: str | None) -> str | None:
    """Find the LUKS2 SPARROW_WALLET partition strictly on boot_disk."""
    if not boot_disk:
        return None
    for part in list_disk_partitions(boot_disk):
        fs_type = run_cmd(["blkid", "-o", "value", "-s", "TYPE", part], check=False, timeout=10)
        if fs_type.returncode != 0 or fs_type.stdout.decode().strip() != "crypto_LUKS":
            continue
        label = run_cmd(["blkid", "-o", "value", "-s", "LABEL", part], check=False, timeout=10)
        if label.returncode != 0 or label.stdout.decode().strip() != VAULT_LUKS_LABEL:
            continue
        is_luks2 = run_cmd(["cryptsetup", "isLuks", "--type", "luks2", part], check=False, timeout=10)
        if is_luks2.returncode == 0:
            return part
    return None


def inspect_disk_geometry(
    boot_disk: str,
    sys_block_root: Path = Path("/sys/block"),
) -> dict[str, Any]:
    """Inspect boot_disk partition table via `sfdisk -J` and calculate trailing free space."""
    disk_name = Path(boot_disk).name
    size_file = sys_block_root / disk_name / "size"
    try:
        total_sectors = int(size_file.read_text().strip())
    except (OSError, ValueError) as exc:
        raise VaultError(f"Unable to read disk size for {boot_disk}: {exc}") from exc

    res = run_cmd(["sfdisk", "-J", boot_disk], check=True, timeout=15)
    data = json.loads(res.stdout.decode("utf-8"))
    ptable = data.get("partitiontable", {})
    label = ptable.get("label", "dos")
    partitions = ptable.get("partitions", [])

    max_end = 0
    used_numbers: set[int] = set()
    for idx, p in enumerate(partitions, start=1):
        start = int(p.get("start", 0))
        size = int(p.get("size", 0))
        end = start + size
        if end > max_end:
            max_end = end
        node = p.get("node", "")
        suffix = node.replace(boot_disk, "").lstrip("p")
        if suffix.isdigit():
            used_numbers.add(int(suffix))
        else:
            used_numbers.add(idx)

    # Align start sector upward to 1 MiB boundary
    start_sector = ((max_end + ALIGN_SECTORS) // ALIGN_SECTORS) * ALIGN_SECTORS

    # Reserve 34 trailing sectors for GPT backup header if GPT
    usable_end = total_sectors - (34 if label == "gpt" else 0)
    free_sectors = max(0, usable_end - start_sector)
    free_space_mb = (free_sectors * SECTOR_SIZE) // (1024 * 1024)

    # Pick next free partition number (MBR allows 1..4 primary partitions)
    max_parts = 4 if label == "dos" else 128
    next_part_num = None
    for n in range(1, max_parts + 1):
        if n not in used_numbers:
            next_part_num = n
            break

    return {
        "label": label,
        "total_sectors": total_sectors,
        "start_sector": start_sector,
        "free_sectors": free_sectors,
        "free_space_mb": free_space_mb,
        "next_part_num": next_part_num,
        "can_initialize": (free_space_mb >= MIN_FREE_SPACE_MB and next_part_num is not None),
    }


def check_airgap_status() -> tuple[bool, list[str], list[str]]:
    """Inspect kernel sysfs for any non-loopback network interfaces or Bluetooth adapters."""
    net_ifaces: list[str] = []
    net_dir = Path("/sys/class/net")
    if net_dir.is_dir():
        for entry in sorted(net_dir.iterdir()):
            if entry.name != "lo":
                net_ifaces.append(entry.name)

    bt_devs: list[str] = []
    bt_dir = Path("/sys/class/bluetooth")
    if bt_dir.is_dir():
        for entry in sorted(bt_dir.iterdir()):
            bt_devs.append(entry.name)

    return (len(net_ifaces) == 0 and len(bt_devs) == 0), net_ifaces, bt_devs


def ensure_wallet_dir_perms() -> None:
    uid, gid = get_kiosk_ids()
    WALLET_DIR.mkdir(parents=True, exist_ok=True)
    os.chown(WALLET_DIR, uid, gid)
    os.chmod(WALLET_DIR, 0o700)


def stop_sparrow_processes(timeout_sec: float = 5.0) -> None:
    """Gracefully terminate Sparrow Wallet processes owned by kiosk so H2 DB flushes cleanly."""
    try:
        kiosk_uid, _ = get_kiosk_ids()
    except KeyError:
        return

    def find_sparrow_pids() -> list[int]:
        pids: list[int] = []
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                st = entry.stat()
                if st.st_uid != kiosk_uid:
                    continue
                cmdline = (entry / "cmdline").read_bytes().decode("utf-8", errors="replace")
                if "sparrowwallet" in cmdline.lower() or "com.sparrowwallet" in cmdline:
                    pids.append(int(entry.name))
            except OSError:
                continue
        return pids

    pids = find_sparrow_pids()
    if not pids:
        return

    log.info("Sending SIGTERM to Sparrow PIDs: %s", pids)
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass

    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        remaining = find_sparrow_pids()
        if not remaining:
            return
        time.sleep(0.25)

    remaining = find_sparrow_pids()
    if remaining:
        log.warning("Force-killing unresponsive Sparrow PIDs: %s", remaining)
        for pid in remaining:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        time.sleep(0.3)


def wipe_ephemeral_sparrow_state() -> None:
    """Remove ephemeral Sparrow logs/config in RAM on lock or shutdown."""
    if not SPARROW_CONFIG_DIR.exists():
        return
    try:
        for root, dirs, files in os.walk(SPARROW_CONFIG_DIR, topdown=False):
            for name in files:
                p = Path(root) / name
                try:
                    p.unlink()
                except OSError:
                    pass
            for name in dirs:
                p = Path(root) / name
                try:
                    if p.is_symlink():
                        p.unlink()
                    else:
                        p.rmdir()
                except OSError:
                    pass
    except OSError:
        pass


def teardown_vault() -> None:
    """Stop Sparrow, flush wallet filesystem buffers, unmount /home/kiosk/wallet, close LUKS mapper, drop caches."""
    stop_sparrow_processes()

    if is_mountpoint(WALLET_DIR):
        sync_res = run_cmd(["sync", "-f", str(WALLET_DIR)], check=False, timeout=20)
        if sync_res.returncode != 0:
            run_cmd(["sync"], check=False, timeout=20)

        unmounted = False
        for _ in range(10):
            res = run_cmd(["umount", str(WALLET_DIR)], check=False, timeout=15)
            if res.returncode == 0:
                unmounted = True
                break
            time.sleep(0.3)
        if not unmounted:
            log.warning("Standard umount busy on %s; retrying lazy detach", WALLET_DIR)
            run_cmd(["umount", "-l", str(WALLET_DIR)], check=False, timeout=15)

    if VAULT_MAPPER_DEV.exists():
        for _ in range(10):
            res = run_cmd(["cryptsetup", "close", VAULT_MAPPER_NAME], check=False, timeout=15)
            if res.returncode == 0:
                break
            time.sleep(0.3)

    wipe_ephemeral_sparrow_state()

    # Evict kernel file caches so decrypted pages do not linger in RAM
    try:
        Path("/proc/sys/vm/drop_caches").write_text("3\n")
    except OSError:
        pass


class VaultDaemon:
    """Handles RPC requests from the kiosk UI concurrently and safely."""

    def __init__(self) -> None:
        self._op_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._busy_op: str | None = None
        self._disk_cache: dict[str, Any] | None = None

    def _set_busy_op(self, op: str | None) -> None:
        with self._state_lock:
            self._busy_op = op

    def _invalidate_disk_cache(self) -> None:
        with self._state_lock:
            self._disk_cache = None

    def _get_disk_info(self, *, refresh: bool = False) -> dict[str, Any]:
        """Return boot USB & LUKS2 partition metadata, caching steady-state USB probes."""
        with self._state_lock:
            cached = None if refresh else self._disk_cache
        if cached is not None:
            vpart = cached.get("vault_partition")
            if vpart is None or Path(vpart).exists():
                return cached

        boot_disk = resolve_boot_usb_disk()
        vault_part = find_vault_partition(boot_disk)
        free_space_mb = 0
        can_init = False
        if boot_disk and not vault_part:
            try:
                geom = inspect_disk_geometry(boot_disk)
                free_space_mb = geom["free_space_mb"]
                can_init = geom["can_initialize"]
            except VaultError as exc:
                log.warning("Geometry inspection failed: %s", exc)

        info = {
            "boot_disk": boot_disk,
            "vault_partition": vault_part,
            "free_space_mb": free_space_mb,
            "can_initialize": can_init,
        }
        if boot_disk is not None:
            with self._state_lock:
                self._disk_cache = info
        return info

    def get_status(self, *, refresh_disk: bool = False) -> dict[str, Any]:
        airgap_ok, net_ifaces, bt_devs = check_airgap_status()
        with self._state_lock:
            busy_op = self._busy_op
            cached = self._disk_cache

        if busy_op is not None:
            info = cached or {
                "boot_disk": None,
                "vault_partition": None,
                "free_space_mb": 0,
                "can_initialize": False,
            }
            return {
                "ok": True,
                "boot_disk": info["boot_disk"],
                "vault_partition": info["vault_partition"],
                "vault_state": busy_op,
                "busy_op": busy_op,
                "mode": "none",
                "free_space_mb": info["free_space_mb"],
                "can_initialize": info["can_initialize"],
                "wallet_dir": str(WALLET_DIR),
                "airgap_ok": airgap_ok,
                "net_interfaces": net_ifaces,
                "bt_devices": bt_devs,
            }

        info = self._get_disk_info(refresh=refresh_disk)
        boot_disk = info["boot_disk"]
        vault_part = info["vault_partition"]
        free_space_mb = info["free_space_mb"]
        can_init = info["can_initialize"]

        mounted, fstype, _src = get_mount_info(WALLET_DIR)

        if mounted and VAULT_MAPPER_DEV.exists() and fstype == "ext4":
            vault_state = "unlocked"
            mode = "luks2"
        elif mounted and fstype == "tmpfs":
            vault_state = "ephemeral"
            mode = "ephemeral"
        elif vault_part:
            vault_state = "locked"
            mode = "none"
        elif can_init:
            vault_state = "uninitialized"
            mode = "none"
        else:
            vault_state = "unavailable"
            mode = "none"

        return {
            "ok": True,
            "boot_disk": boot_disk,
            "vault_partition": vault_part,
            "vault_state": vault_state,
            "busy_op": None,
            "mode": mode,
            "free_space_mb": free_space_mb,
            "can_initialize": can_init,
            "wallet_dir": str(WALLET_DIR),
            "airgap_ok": airgap_ok,
            "net_interfaces": net_ifaces,
            "bt_devices": bt_devs,
        }

    def cmd_init(self, passphrase: str) -> dict[str, Any]:
        if len(passphrase) < MIN_PASSPHRASE_LEN:
            raise VaultError(f"Passphrase must be at least {MIN_PASSPHRASE_LEN} characters long.")

        if not self._op_lock.acquire(blocking=False):
            raise VaultError("Another vault operation is already in progress. Please wait.")

        try:
            self._set_busy_op("initializing")
            self._cmd_init_locked(passphrase)
        finally:
            self._invalidate_disk_cache()
            self._set_busy_op(None)
            self._op_lock.release()

        return self.get_status(refresh_disk=True)

    def _cmd_init_locked(self, passphrase: str) -> None:
        if is_mountpoint(WALLET_DIR) or VAULT_MAPPER_DEV.exists():
            raise VaultError("Vault is already active. Lock it first.")

        boot_disk = resolve_boot_usb_disk()
        if not boot_disk:
            raise VaultError("Boot USB disk not detected; cannot initialize persistent vault.")

        if find_vault_partition(boot_disk):
            raise VaultError("A LUKS2 wallet vault partition already exists on this USB drive.")

        geom = inspect_disk_geometry(boot_disk)
        if not geom["can_initialize"]:
            raise VaultError(
                f"Insufficient unallocated space ({geom['free_space_mb']} MiB; need >= {MIN_FREE_SPACE_MB} MiB) "
                "or no free partition slot on boot USB."
            )

        part_num = int(geom["next_part_num"])
        start_sector = int(geom["start_sector"])
        label = geom["label"]

        # For GPT disks imaged from smaller ISOs, move backup header to end of USB first
        if label == "gpt":
            run_cmd(["sgdisk", "-e", boot_disk], check=True, timeout=30)

        part_type = "83" if label == "dos" else "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
        sfdisk_spec = f"{start_sector},,{part_type}\n".encode("utf-8")

        log.info("Creating partition #%d on %s starting at sector %d (%s)", part_num, boot_disk, start_sector, label)
        run_cmd(
            ["sfdisk", "--append", "--no-reread", "--force", boot_disk],
            input_bytes=sfdisk_spec,
            check=True,
            timeout=30,
        )

        # Wait briefly for udev/kernel to notice the new partition; if not yet registered
        # (e.g., when another partition is busy), add it explicitly via partx.
        new_part = f"{boot_disk}{part_num}"
        run_cmd(["udevadm", "settle", "--timeout=10"], check=False, timeout=15)
        if not Path(new_part).exists():
            run_cmd(["partx", "--update", "--nr", str(part_num), boot_disk], check=False, timeout=15)
            run_cmd(["udevadm", "settle", "--timeout=10"], check=False, timeout=15)
        if not Path(new_part).exists():
            run_cmd(["partx", "--add", "--nr", str(part_num), boot_disk], check=True, timeout=15)
            run_cmd(["udevadm", "settle", "--timeout=10"], check=False, timeout=15)

        if not Path(new_part).exists():
            raise VaultError(f"Kernel did not create partition node {new_part}.")

        pass_bytes = passphrase.encode("utf-8")
        try:
            log.info("Formatting %s with LUKS2 (AES-256-XTS + Argon2id)", new_part)
            run_cmd(
                [
                    "cryptsetup",
                    "luksFormat",
                    "--batch-mode",
                    "--type",
                    "luks2",
                    "--cipher",
                    "aes-xts-plain64",
                    "--key-size",
                    "512",
                    "--hash",
                    "sha512",
                    "--pbkdf",
                    "argon2id",
                    "--pbkdf-memory",
                    "262144",
                    "--pbkdf-parallel",
                    "4",
                    "--iter-time",
                    "2000",
                    "--label",
                    VAULT_LUKS_LABEL,
                    "--subsystem",
                    VAULT_LUKS_SUBSYSTEM,
                    "--key-file",
                    "-",
                    new_part,
                ],
                input_bytes=pass_bytes,
                check=True,
                timeout=120,
            )

            log.info("Opening LUKS2 vault %s as %s", new_part, VAULT_MAPPER_NAME)
            run_cmd(
                [
                    "cryptsetup",
                    "open",
                    "--type",
                    "luks2",
                    "--key-file",
                    "-",
                    new_part,
                    VAULT_MAPPER_NAME,
                ],
                input_bytes=pass_bytes,
                check=True,
                timeout=60,
            )
        finally:
            pass_bytes = b""

        try:
            log.info("Formatting decrypted vault as ext4 (%s)", VAULT_LUKS_LABEL)
            run_cmd(
                [
                    "mkfs.ext4",
                    "-F",
                    "-q",
                    "-L",
                    VAULT_LUKS_LABEL,
                    "-m",
                    "1",
                    "-O",
                    "metadata_csum",
                    str(VAULT_MAPPER_DEV),
                ],
                check=True,
                timeout=120,
            )
            self._mount_decrypted_vault()
        except Exception:
            teardown_vault()
            raise

    def cmd_unlock(self, passphrase: str) -> dict[str, Any]:
        if not passphrase:
            raise VaultError("Passphrase cannot be empty.")

        if not self._op_lock.acquire(blocking=False):
            raise VaultError("Another vault operation is already in progress. Please wait.")

        try:
            self._set_busy_op("unlocking")
            self._cmd_unlock_locked(passphrase)
        finally:
            self._invalidate_disk_cache()
            self._set_busy_op(None)
            self._op_lock.release()

        return self.get_status(refresh_disk=True)

    def _cmd_unlock_locked(self, passphrase: str) -> None:
        if is_mountpoint(WALLET_DIR) and VAULT_MAPPER_DEV.exists():
            return

        # If ephemeral tmpfs was mounted, unmount it cleanly before mounting LUKS2
        if is_mountpoint(WALLET_DIR):
            teardown_vault()

        boot_disk = resolve_boot_usb_disk()
        vault_part = find_vault_partition(boot_disk)
        if not vault_part:
            raise VaultError("No LUKS2 SPARROW_WALLET partition found on the boot USB drive.")

        pass_bytes = passphrase.encode("utf-8")
        try:
            res = run_cmd(
                [
                    "cryptsetup",
                    "open",
                    "--type",
                    "luks2",
                    "--key-file",
                    "-",
                    vault_part,
                    VAULT_MAPPER_NAME,
                ],
                input_bytes=pass_bytes,
                check=False,
                timeout=60,
            )
            if res.returncode != 0:
                raise VaultError("Incorrect passphrase or corrupted LUKS2 vault.")
        finally:
            pass_bytes = b""

        try:
            fs_res = run_cmd(["blkid", "-o", "value", "-s", "TYPE", str(VAULT_MAPPER_DEV)], check=False, timeout=10)
            if fs_res.returncode != 0 or fs_res.stdout.decode().strip() != "ext4":
                raise VaultError("Decrypted vault does not contain a valid ext4 filesystem.")

            # Run non-interactive filesystem check (rc 0=clean, 1=errors corrected)
            fsck = run_cmd(["e2fsck", "-p", str(VAULT_MAPPER_DEV)], check=False, timeout=60)
            if fsck.returncode not in (0, 1):
                raise VaultError(f"Filesystem check failed on decrypted vault (rc={fsck.returncode}).")

            self._mount_decrypted_vault()
        except Exception:
            teardown_vault()
            raise

    def _mount_decrypted_vault(self) -> None:
        WALLET_DIR.mkdir(parents=True, exist_ok=True)
        run_cmd(
            [
                "mount",
                "-t",
                "ext4",
                "-o",
                "nodev,nosuid,noexec,noatime,errors=remount-ro",
                str(VAULT_MAPPER_DEV),
                str(WALLET_DIR),
            ],
            check=True,
            timeout=15,
        )
        ensure_wallet_dir_perms()
        log.info("Mounted LUKS2 vault exclusively at %s", WALLET_DIR)

    def cmd_ephemeral(self) -> dict[str, Any]:
        if not self._op_lock.acquire(blocking=False):
            raise VaultError("Another vault operation is already in progress. Please wait.")

        try:
            if is_mountpoint(WALLET_DIR) and VAULT_MAPPER_DEV.exists():
                raise VaultError("LUKS2 vault is currently unlocked; lock it before switching to ephemeral mode.")

            if not is_mountpoint(WALLET_DIR):
                uid, gid = get_kiosk_ids()
                WALLET_DIR.mkdir(parents=True, exist_ok=True)
                run_cmd(
                    [
                        "mount",
                        "-t",
                        "tmpfs",
                        "-o",
                        f"size=256M,mode=0700,uid={uid},gid={gid},nodev,nosuid,noexec",
                        "sparrow-ephemeral-wallet",
                        str(WALLET_DIR),
                    ],
                    check=True,
                    timeout=15,
                )
                log.info("Mounted ephemeral RAM-only wallet tmpfs at %s", WALLET_DIR)
        finally:
            self._invalidate_disk_cache()
            self._op_lock.release()

        return self.get_status()

    def cmd_lock(self) -> dict[str, Any]:
        with self._op_lock:
            self._set_busy_op("locking")
            try:
                teardown_vault()
            finally:
                self._invalidate_disk_cache()
                self._set_busy_op(None)
        return self.get_status(refresh_disk=True)

    def cmd_power(self, action: str) -> dict[str, Any]:
        if action not in ("poweroff", "reboot"):
            raise VaultError("Invalid power action.")
        with self._op_lock:
            self._set_busy_op("powering_off" if action == "poweroff" else "rebooting")
            teardown_vault()
            run_cmd(["systemctl", action, "--no-block"], check=False, timeout=15)
        return {"ok": True, "action": action}

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        cmd = req.get("cmd")
        if cmd == "status":
            return self.get_status()
        if cmd == "init":
            pw = req.get("passphrase")
            if not isinstance(pw, str):
                raise VaultError("Missing passphrase.")
            try:
                return self.cmd_init(pw)
            finally:
                req.pop("passphrase", None)
        if cmd == "unlock":
            pw = req.get("passphrase")
            if not isinstance(pw, str):
                raise VaultError("Missing passphrase.")
            try:
                return self.cmd_unlock(pw)
            finally:
                req.pop("passphrase", None)
        if cmd == "ephemeral":
            return self.cmd_ephemeral()
        if cmd == "lock":
            return self.cmd_lock()
        if cmd in ("poweroff", "reboot"):
            return self.cmd_power(cmd)
        raise VaultError(f"Unknown command: {cmd!r}")


def verify_peer_credentials(conn: socket.socket) -> bool:
    """Allow connections strictly from UID 0 (root) or KIOSK_USER."""
    ucred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", ucred)
    allowed_uids = {0}
    try:
        kiosk_uid, _ = get_kiosk_ids()
        allowed_uids.add(kiosk_uid)
    except KeyError:
        pass
    return uid in allowed_uids


def _handle_client_connection(
    conn: socket.socket,
    daemon: VaultDaemon,
    sem: threading.BoundedSemaphore,
    *,
    check_peer_uid: bool = True,
) -> None:
    try:
        with conn:
            conn.settimeout(10.0)
            try:
                if check_peer_uid and not verify_peer_credentials(conn):
                    resp = {"ok": False, "error": "Unauthorized peer UID."}
                else:
                    raw = b""
                    while len(raw) < MAX_REQUEST_BYTES:
                        chunk = conn.recv(MAX_REQUEST_BYTES - len(raw))
                        if not chunk:
                            break
                        raw += chunk
                        if b"\n" in raw:
                            break
                    if not raw.strip():
                        return
                    line = raw.split(b"\n", 1)[0].decode("utf-8", errors="strict")
                    req = json.loads(line)
                    if not isinstance(req, dict):
                        raise VaultError("Malformed JSON object.")
                    resp = daemon.handle_request(req)
            except VaultError as exc:
                resp = {"ok": False, "error": str(exc)}
            except Exception as exc:
                log.exception("Unhandled error servicing request")
                resp = {"ok": False, "error": f"Internal error: {exc}"}

            try:
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
            except OSError:
                pass
    finally:
        sem.release()


def serve_forever(
    *,
    socket_path: Path = SOCKET_PATH,
    daemon: VaultDaemon | None = None,
    stop_event: threading.Event | None = None,
    check_peer_uid: bool = True,
) -> None:
    daemon = daemon or VaultDaemon()
    sock_dir = socket_path.parent
    sock_dir.mkdir(parents=True, exist_ok=True)

    if socket_path == SOCKET_PATH:
        os.chmod(sock_dir, 0o750)
        try:
            kiosk_gid = grp.getgrnam(KIOSK_USER).gr_gid
            os.chown(sock_dir, 0, kiosk_gid)
        except KeyError:
            kiosk_gid = 0
    else:
        kiosk_gid = None

    if socket_path.exists():
        socket_path.unlink()

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(socket_path))
    if kiosk_gid is not None:
        os.chown(socket_path, 0, kiosk_gid)
        os.chmod(socket_path, 0o660)
    srv.listen(SOCKET_BACKLOG)

    running = True

    if stop_event is None:
        def _handle_sig(_signum: int, _frame: Any) -> None:
            nonlocal running
            running = False

        signal.signal(signal.SIGTERM, _handle_sig)
        signal.signal(signal.SIGINT, _handle_sig)

    sem = threading.BoundedSemaphore(MAX_CONCURRENT_CONNS)
    log.info("Listening on %s (backlog=%d)", socket_path, SOCKET_BACKLOG)
    srv.settimeout(0.5)
    while running and (stop_event is None or not stop_event.is_set()):
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            raise

        if not sem.acquire(timeout=2.0):
            try:
                conn.sendall(b'{"ok": false, "error": "Vault daemon busy; please retry."}\n')
            except OSError:
                pass
            conn.close()
            continue

        t = threading.Thread(
            target=_handle_client_connection,
            args=(conn, daemon, sem),
            kwargs={"check_peer_uid": check_peer_uid},
            daemon=True,
        )
        t.start()

    srv.close()
    if socket_path.exists():
        try:
            socket_path.unlink()
        except OSError:
            pass


def main() -> int:
    if "--teardown-only" in sys.argv:
        log.info("Running shutdown vault teardown")
        teardown_vault()
        return 0
    serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
