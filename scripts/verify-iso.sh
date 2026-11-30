#!/usr/bin/env bash
# Sparrow Wallet Kiosk — Static ISO Security & Integrity Auditor
# Inspects a built ISO image (bootloaders, partition table, initramfs, and squashfs)
# to verify all air-gap, storage-lockdown, SUID, GRUB, and Sparrow Wallet invariants.
set -euo pipefail

ISO_PATH="${1:-}"
if [[ -z "${ISO_PATH}" || ! -f "${ISO_PATH}" ]]; then
    echo "Usage: $(basename "$0") <path-to-sparrow-kiosk.iso>" >&2
    exit 1
fi

export PATH="/usr/sbin:/sbin:${PATH}"

TMP_DIR="$(mktemp -d)"
trap 'chmod -R u+w "${TMP_DIR}" 2>/dev/null || true; rm -rf "${TMP_DIR}"' EXIT

PASS=0
FAIL=0

pass() { echo "  [PASS] $*"; PASS=$((PASS + 1)); }
fail() { echo "  [FAIL] $*" >&2; FAIL=$((FAIL + 1)); }

echo "=== Sparrow Wallet Kiosk Static Security Audit ==="
echo "ISO: ${ISO_PATH} ($(du -h "${ISO_PATH}" | awk '{print $1}'))"
echo ""

# 1. Inspect hybrid ISO partition layout
echo "[1/6] Checking hybrid BIOS+UEFI bootable structure..."
if fdisk -l "${ISO_PATH}" 2>/dev/null | grep -qiE "EFI|iso9660|Hidden HPFS|Empty"; then
    pass "Hybrid partition table detected in ISO"
else
    fail "Hybrid partition table missing from ISO"
fi

# Extract live kernel, initrd, grub.cfg, and squashfs via xorriso
xorriso -osirrox on -indev "${ISO_PATH}" \
    -extract /boot/grub/grub.cfg "${TMP_DIR}/grub.cfg" \
    -extract /live "${TMP_DIR}/live" >/dev/null 2>&1

if [[ -f "${TMP_DIR}/grub.cfg" ]]; then
    pass "GRUB configuration present (/boot/grub/grub.cfg)"
else
    fail "Missing /boot/grub/grub.cfg"
fi

# 2. Verify GRUB lockdown and kernel cmdline hardening
echo "[2/6] Auditing GRUB bootloader lockdown..."
if grep -q 'set superusers="kiosk-locked"' "${TMP_DIR}/grub.cfg" && grep -q 'password_pbkdf2 kiosk-locked' "${TMP_DIR}/grub.cfg"; then
    pass "GRUB editing ('e') and command line ('c') locked via PBKDF2 superuser"
else
    fail "GRUB superuser lock missing in grub.cfg"
fi

if grep -q 'nopersistence' "${TMP_DIR}/grub.cfg" && grep -q 'live-config.noroot' "${TMP_DIR}/grub.cfg" && grep -q 'lockdown=integrity' "${TMP_DIR}/grub.cfg"; then
    pass "Hardened kernel cmdline flags present (nopersistence, noroot, lockdown=integrity)"
else
    fail "Hardened kernel cmdline flags incomplete in grub.cfg"
fi

# 3. Audit initramfs for forbidden modules
echo "[3/6] Auditing initramfs for forbidden network/BT/internal-storage drivers..."
INITRD="$(find "${TMP_DIR}/live" -maxdepth 1 -name 'initrd.img*' | head -n 1)"
if [[ -z "${INITRD}" ]]; then
    fail "Initramfs not found in /live"
else
    INITRD_LIST="${TMP_DIR}/initrd.list"
    if command -v lsinitramfs >/dev/null 2>&1; then
        lsinitramfs "${INITRD}" > "${INITRD_LIST}"
    else
        python3 - "${INITRD}" > "${INITRD_LIST}" <<'PY'
import subprocess, sys
data = open(sys.argv[1], "rb").read()
out = []
pos = 0
n = len(data)
# Parse any leading uncompressed newc cpio segments (Debian Trixie stores pre-compressed .ko.xz here)
while pos + 6 <= n and data[pos:pos+6] in (b"070701", b"070702"):
    c = subprocess.run(["cpio", "-t"], input=data[pos:], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    if c.returncode == 0 and c.stdout:
        out.append(c.stdout)
    # Advance past TRAILER!!! record + 4-byte alignment + NUL padding
    tr = data.find(b"TRAILER!!!\x00", pos)
    if tr == -1:
        break
    pos = tr + len(b"TRAILER!!!\x00")
    while pos < n and data[pos] == 0:
        pos += 1
# Parse trailing compressed cpio segment (zstd, gzip, or xz)
for magic, cmd in [(b"\x28\xb5\x2f\xfd", ["zstd", "-dc"]), (b"\x1f\x8b\x08", ["gzip", "-dc"]), (b"\xfd7zXZ\x00", ["xz", "-dc"])]:
    mpos = data.find(magic, pos)
    if mpos != -1:
        r = subprocess.run(cmd, input=data[mpos:], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if r.returncode == 0 and r.stdout[:6] in (b"070701", b"070702"):
            c = subprocess.run(["cpio", "-t"], input=r.stdout, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            if c.returncode == 0 and c.stdout:
                out.append(c.stdout)
                break
sys.stdout.buffer.write(b"".join(out))
PY
    fi

    if [[ ! -s "${INITRD_LIST}" ]]; then
        fail "Could not list files inside initramfs ${INITRD}"
    elif grep -E '/(ahci|nvme|mmc_core|bluetooth|btusb|iwlwifi|cfg80211|e1000|r8169|virtio_net|virtio_blk|thunderbolt|firewire-core)\.ko' "${INITRD_LIST}"; then
        fail "Forbidden driver found inside initramfs!"
    else
        pass "Zero forbidden network/BT/internal-storage drivers in initramfs"
    fi

    if grep -qE 'usb-storage\.ko' "${INITRD_LIST}" && grep -qE 'dm-crypt\.ko' "${INITRD_LIST}"; then
        pass "Required USB boot (usb-storage) & LUKS2 (dm-crypt) modules present in initramfs"
    else
        fail "Missing usb-storage or dm-crypt module in initramfs"
    fi
fi

# 4. Inspect squashfs contents
echo "[4/6] Auditing squashfs root filesystem..."
SQUASHFS="${TMP_DIR}/live/filesystem.squashfs"
SQUASH_LIST="${TMP_DIR}/squash.list"
unsquashfs -ll "${SQUASHFS}" > "${SQUASH_LIST}"

if grep -qE '/lib/modules/.*/kernel/(drivers/net|drivers/bluetooth|drivers/ata|drivers/nvme|drivers/mmc|drivers/thunderbolt|drivers/firewire|net/bluetooth|net/wireless)/.*\.ko' "${SQUASH_LIST}"; then
    fail "Forbidden kernel modules still exist in squashfs!"
else
    pass "All network, Bluetooth, SATA/NVMe/MMC, Thunderbolt, and FireWire kernel modules removed"
fi

if grep -qE '/lib/modules/.*/kernel/fs/(vfat|fat|exfat|ntfs|btrfs|xfs|cifs|nfs|fuse)/.*\.ko' "${SQUASH_LIST}"; then
    fail "Forbidden external/network filesystem modules still exist in squashfs!"
else
    pass "All non-kiosk filesystem modules (vfat/exfat/ntfs/btrfs/xfs/cifs/nfs/fuse) removed"
fi

if grep -qE '/lib/modules/.*/kernel/drivers/media/usb/uvc/uvcvideo\.ko' "${SQUASH_LIST}"; then
    pass "UVC webcam driver (uvcvideo) preserved for QR code scanning"
else
    fail "UVC webcam driver (uvcvideo) missing!"
fi

# 5. Check SUID/SGID binaries and forbidden tools
echo "[5/6] Auditing privilege escalation surface & forbidden binaries..."
SUID_HITS="$(awk '$1 ~ /^-[rwx-]{2}[sS]/ || $1 ~ /^-[rwx-]{5}[sS]/ { print $1, $6 }' "${SQUASH_LIST}")"
if [[ -n "${SUID_HITS}" ]]; then
    echo "${SUID_HITS}" >&2
    fail "SUID/SGID binaries detected in squashfs!"
else
    pass "Zero SUID/SGID binaries in entire root filesystem"
fi

if grep -qE 'squashfs-root/usr/bin/(sudo|ssh|curl|wget|xterm|nc|nmap)$' "${SQUASH_LIST}"; then
    fail "Forbidden network/admin/terminal binary found in squashfs!"
else
    pass "Forbidden tools (sudo, ssh, curl, wget, xterm, nc, nmap) absent"
fi

# 6. Check Sparrow Wallet installation & kiosk lockdown artifacts
echo "[6/6] Auditing Sparrow Wallet & kiosk runtime components..."
for required in \
    "squashfs-root/opt/sparrowwallet/bin/Sparrow" \
    "squashfs-root/usr/lib/sparrow-kiosk/sparrow-vaultd.py" \
    "squashfs-root/usr/lib/sparrow-kiosk/sparrow-usb-lockdown.py" \
    "squashfs-root/usr/lib/sparrow-kiosk/display_scale.py" \
    "squashfs-root/usr/lib/sparrow-kiosk/kiosk-bar.py" \
    "squashfs-root/usr/lib/sparrow-kiosk/vault-ui.py" \
    "squashfs-root/usr/lib/sparrow-kiosk/openbox-rc.xml" \
    "squashfs-root/usr/lib/sparrow-kiosk/kiosk-login-shell" \
    "squashfs-root/usr/bin/sparrow-kiosk-launch" \
    "squashfs-root/etc/nftables.conf" \
    "squashfs-root/etc/usbguard/usbguard-daemon.conf" \
    "squashfs-root/etc/X11/xorg.conf.d/10-kiosk-lockdown.conf" \
    "squashfs-root/etc/X11/xorg.conf.d/20-touchpad.conf" \
    "squashfs-root/etc/udev/rules.d/99-sparrow-kiosk-lockdown.rules" \
    "squashfs-root/home/kiosk/wallet"; do
    if grep -q "${required}" "${SQUASH_LIST}"; then
        pass "Present: /${required#squashfs-root/}"
    else
        fail "Missing required file: /${required#squashfs-root/}"
    fi
done

if grep -qE '^-rw------- .*squashfs-root/etc/usbguard/usbguard-daemon\.conf$' "${SQUASH_LIST}"; then
    pass "USBGuard daemon config strictly mode 0600"
else
    fail "USBGuard daemon config is not mode 0600!"
fi

if grep -q "squashfs-root/opt/sparrowwallet/lib/runtime/conf/udev" "${SQUASH_LIST}"; then
    fail "Hardware wallet udev rules were not stripped from Sparrow installation!"
else
    pass "Hardware wallet udev rules stripped from /opt/sparrowwallet"
fi

# Verify root & kiosk password hashes are locked and shells are restricted
unsquashfs -f -d "${TMP_DIR}/check" "${SQUASHFS}" etc/passwd etc/shadow >/dev/null 2>&1
if grep -q '^root:.*:/usr/sbin/nologin$' "${TMP_DIR}/check/etc/passwd" && grep -q '^root:!' "${TMP_DIR}/check/etc/shadow"; then
    pass "root account locked with /usr/sbin/nologin"
else
    fail "root account is not properly locked!"
fi

if grep -q '^kiosk:.*:/usr/lib/sparrow-kiosk/kiosk-login-shell$' "${TMP_DIR}/check/etc/passwd" && grep -q '^kiosk:!' "${TMP_DIR}/check/etc/shadow"; then
    pass "kiosk user locked to non-interactive kiosk-login-shell"
else
    fail "kiosk user shell/password not properly restricted!"
fi

echo ""
echo "=== Audit Summary: ${PASS} passed, ${FAIL} failed ==="
[[ "${FAIL}" -eq 0 ]]
