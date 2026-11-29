#!/usr/bin/env bash
# Sparrow Wallet Kiosk — End-to-End QEMU Runtime Verification
#
# Boots the ACTUAL unmodified production ISO in QEMU from an emulated USB stick
# (with extra trailing free space), while ALSO attaching hostile hardware:
#   - An internal SATA/AHCI disk (must be INVISIBLE)
#   - An internal NVMe disk (must be INVISIBLE)
#   - A second external USB flash drive (must be DEAUTHORIZED / BLOCKED)
#   - A PCI e1000 Ethernet NIC + virtio-net NIC (must be INVISIBLE / 0 non-lo ifaces)
#
# Uses a temporary overlay cpio appended ONLY in QEMU's -initrd (leaving the
# production ISO 100% untouched) to run in-guest runtime assertions over ttyS0:
#   1. Verify 0 non-loopback network interfaces and 0 Bluetooth adapters
#   2. Verify internal SATA/NVMe disks do NOT appear in /sys/block
#   3. Verify second USB mass storage stick is deauthorized by USBGuard/sparrow-usb-lockdown
#   4. Verify nftables drop-all ruleset is active
#   5. Verify sparrow-vaultd initializes LUKS2 persistence on boot USB free space,
#      mounts it exclusively at /home/kiosk/wallet with nodev,nosuid,noexec,
#      writes a secret test wallet file, locks/closes LUKS2 (wiping mapper),
#      re-unlocks with the passphrase, and verifies the wallet file persisted!
#   6. Reboots QEMU cleanly and confirms the persisted wallet survives a full cold reboot!
set -euo pipefail

ISO_PATH="${1:-}"
if [[ -z "${ISO_PATH}" || ! -f "${ISO_PATH}" ]]; then
    echo "Usage: $(basename "$0") <path-to-sparrow-kiosk.iso>" >&2
    exit 1
fi

for tool in qemu-system-x86_64 xorriso cpio gzip truncate; do
    command -v "${tool}" >/dev/null 2>&1 || {
        echo "[test-qemu] ERROR: Missing required host tool: ${tool}" >&2
        exit 1
    }
done

TMP_DIR="$(mktemp -d)"
trap 'chmod -R u+w "${TMP_DIR}" 2>/dev/null || true; rm -rf "${TMP_DIR}"' EXIT

echo "[test-qemu] Preparing emulated 2.5 GiB boot USB image from production ISO..."
USB_IMG="${TMP_DIR}/boot-usb.img"
cp "${ISO_PATH}" "${USB_IMG}"
truncate -s 2560M "${USB_IMG}"

# Hostile disks that MUST stay completely invisible/blocked inside the kiosk
SATA_IMG="${TMP_DIR}/hostile-sata.img"
NVME_IMG="${TMP_DIR}/hostile-nvme.img"
USB2_IMG="${TMP_DIR}/hostile-usb2.img"
truncate -s 64M "${SATA_IMG}"
truncate -s 64M "${NVME_IMG}"
truncate -s 64M "${USB2_IMG}"

# Extract untouched production kernel + initrd + cmdline from the production ISO
xorriso -osirrox on -indev "${ISO_PATH}" \
    -extract /boot/grub/grub.cfg "${TMP_DIR}/grub.cfg" \
    -extract /live "${TMP_DIR}/live" >/dev/null 2>&1

VMLINUZ="$(find "${TMP_DIR}/live" -maxdepth 1 -name 'vmlinuz*' | head -n 1)"
INITRD="$(find "${TMP_DIR}/live" -maxdepth 1 -name 'initrd.img*' | head -n 1)"

# Extract exact production kernel cmdline from grub.cfg (strip findiso=${iso_path} and quiet)
PROD_APPEND="$(awk '/^\s*linux\s+/ { $1=""; $2=""; print; exit }' "${TMP_DIR}/grub.cfg" \
    | sed 's|findiso=\${iso_path}||g; s|\bquiet\b||g')"

# Build a temporary live-bottom initramfs test overlay (NEVER part of the production ISO!)
# that injects a one-shot systemd verification unit writing results to ttyS0 and powering off.
build_test_initrd() {
    local phase="$1"
    local out_initrd="$2"
    local cpio_dir="${TMP_DIR}/overlay-${phase}"
    rm -rf "${cpio_dir}"
    mkdir -p "${cpio_dir}/scripts/live-bottom"

    cat > "${cpio_dir}/scripts/live-bottom/99sparrow_e2e_test" <<'HOOK'
#!/bin/sh
PREREQ=""
prereqs() { echo "$PREREQ"; }
case "${1:-}" in prereqs) prereqs; exit 0;; esac

cat > /root/etc/systemd/system/sparrow-e2e-verify.service <<'UNIT'
[Unit]
Description=Temporary QEMU E2E Verification Harness
After=sparrow-usb-lockdown.service usbguard.service nftables.service sparrow-vaultd.service
Wants=sparrow-usb-lockdown.service usbguard.service nftables.service sparrow-vaultd.service

[Service]
Type=oneshot
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
ExecStart=/bin/sh /usr/local/sbin/sparrow-e2e-run.sh
ExecStopPost=/bin/systemctl poweroff --no-block

[Install]
WantedBy=multi-user.target
UNIT

mkdir -p /root/usr/local/sbin /root/etc/systemd/system/multi-user.target.wants
ln -sf /etc/systemd/system/sparrow-e2e-verify.service /root/etc/systemd/system/multi-user.target.wants/sparrow-e2e-verify.service

cat > /root/usr/local/sbin/sparrow-e2e-run.sh <<'RUNNER'
#!/bin/sh
set -eu

PHASE="__PHASE__"
echo "=== E2E_START phase=${PHASE} ==="

fail() {
    echo "E2E_FAIL: $*"
    exit 1
}
pass() {
    echo "E2E_PASS: $*"
}

# 1. Verify ZERO non-loopback network interfaces
NON_LO="$(ls /sys/class/net | grep -v '^lo$' || true)"
if [ -n "${NON_LO}" ]; then
    fail "Unexpected network interfaces present: ${NON_LO}"
fi
pass "Zero non-loopback network interfaces (e1000 & virtio-net blocked)"

# 2. Verify ZERO Bluetooth adapters
if [ -d /sys/class/bluetooth ] && [ -n "$(ls -A /sys/class/bluetooth 2>/dev/null || true)" ]; then
    fail "Bluetooth adapter detected!"
fi
pass "Zero Bluetooth adapters"

# 3. Verify internal SATA & NVMe disks are completely invisible
if ls /sys/block | grep -qE '^(nvme|vd|hd|mmcblk)'; then
    fail "Internal non-USB block device detected: $(ls /sys/block)"
fi
SD_DEVS="$(ls /sys/block | grep '^sd' || true)"
SD_COUNT="$(echo "${SD_DEVS}" | grep -c '^sd' || true)"
echo "Visible sd block devices: ${SD_DEVS} (count=${SD_COUNT})"
if [ "${SD_COUNT}" -ne 1 ]; then
    fail "Expected exactly 1 sd block device (the boot USB only), got ${SD_COUNT}: ${SD_DEVS}"
fi
pass "Internal SATA/NVMe AND second external USB storage completely blocked (only boot USB visible)"

# 4. Verify nftables drop-all policy is active
if nft list ruleset | grep -q 'table inet sparrow_airgap' && nft list ruleset | grep -q 'policy drop'; then
    pass "nftables drop-all air-gap firewall active"
else
    fail "nftables sparrow_airgap drop-all ruleset not active!"
fi

# 5. Verify USBGuard is active and running (allow brief startup settling under TCG emulation)
UG_OK=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    if systemctl is-active --quiet usbguard.service; then
        UG_OK=1
        break
    fi
    sleep 1
done
if [ "${UG_OK}" -eq 1 ]; then
    pass "usbguard.service active"
else
    systemctl status --no-pager usbguard.service || true
    journalctl --no-pager -u usbguard.service -n 20 || true
    fail "usbguard.service is not active!"
fi

# 6. Verify sparrow-vaultd LUKS2 persistence lifecycle
python3 - "${PHASE}" <<'PY'
import json, os, socket, subprocess, sys
from pathlib import Path

phase = sys.argv[1]
SOCK = "/run/sparrow-vault/vaultd.sock"
PW = "correct-horse-battery-staple-2026!"
WALLET_FILE = Path("/home/kiosk/wallet/test-multisig.mv.db")

def rpc(payload):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(120)
    s.connect(SOCK)
    s.sendall((json.dumps(payload) + "\n").encode())
    buf = b""
    while b"\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf.decode().strip())

st = rpc({"cmd": "status"})
print("Vault status:", st)
assert st["ok"], f"status failed: {st}"
assert st["airgap_ok"] is True, f"airgap_ok false: {st}"

if phase == "boot1":
    assert st["vault_state"] == "uninitialized", f"Expected uninitialized, got {st}"
    assert st["can_initialize"] is True, f"Expected can_initialize=True, got {st}"

    # Initialize LUKS2 vault on remaining boot USB space
    res = rpc({"cmd": "init", "passphrase": PW})
    assert res["ok"] and res["vault_state"] == "unlocked", f"init failed: {res}"

    # Verify mount options strictly include nodev, nosuid, noexec and ONLY /home/kiosk/wallet
    opts = subprocess.check_output(["findmnt", "-n", "-o", "OPTIONS", "/home/kiosk/wallet"]).decode().strip()
    print("Mount options:", opts)
    for req in ("nodev", "nosuid", "noexec"):
        assert req in opts.split(","), f"Missing mount option {req}: {opts}"

    # Verify exclusive persistence: write a wallet file in /home/kiosk/wallet and an ephemeral file outside
    WALLET_FILE.write_text("SPARROW_TEST_WALLET_PAYLOAD_V1\n")
    os.chown(WALLET_FILE, 1000, 1000)
    Path("/home/kiosk/ephemeral-outside.txt").write_text("MUST_NOT_PERSIST\n")

    # Lock vault -> verifies unmount & cryptsetup close
    locked = rpc({"cmd": "lock"})
    assert locked["ok"] and locked["vault_state"] == "locked", f"lock failed: {locked}"
    assert not Path("/dev/mapper/sparrow-wallet").exists(), "LUKS mapper still open after lock!"

    # Wrong passphrase must fail
    bad = rpc({"cmd": "unlock", "passphrase": "wrong-password-attempt"})
    assert not bad["ok"], f"Wrong passphrase should fail: {bad}"

    print("E2E_PASS: Phase 1 LUKS2 init, hardened mount, lock/key-wipe, and bad-passphrase rejection verified")

elif phase == "boot2":
    assert st["vault_state"] == "locked", f"Expected locked vault after cold reboot, got {st}"
    assert not Path("/home/kiosk/ephemeral-outside.txt").exists(), "File outside /home/kiosk/wallet persisted!"

    res = rpc({"cmd": "unlock", "passphrase": PW})
    assert res["ok"] and res["vault_state"] == "unlocked", f"unlock failed after reboot: {res}"
    assert WALLET_FILE.read_text().strip() == "SPARROW_TEST_WALLET_PAYLOAD_V1", "Wallet file did not survive reboot!"

    locked = rpc({"cmd": "lock"})
    assert locked["ok"] and locked["vault_state"] == "locked", f"final lock failed: {locked}"
    print("E2E_PASS: Phase 2 cold-reboot LUKS2 persistence exclusively for /home/kiosk/wallet verified")
PY

echo "=== E2E_ALL_PASSED phase=${PHASE} ==="
RUNNER
sed -i "s|__PHASE__|__PHASE_VAL__|g" /root/usr/local/sbin/sparrow-e2e-run.sh
chmod 0755 /root/usr/local/sbin/sparrow-e2e-run.sh
HOOK
    sed -i "s|__PHASE_VAL__|${phase}|g" "${cpio_dir}/scripts/live-bottom/99sparrow_e2e_test"
    chmod 0755 "${cpio_dir}/scripts/live-bottom/99sparrow_e2e_test"

    cat > "${cpio_dir}/scripts/live-bottom/ORDER" <<'ORDER'
/scripts/live-bottom/99sparrow_e2e_test "$@"
[ -e /conf/param.conf ] && . /conf/param.conf
ORDER

    (cd "${cpio_dir}" && find . | cpio -H newc -o --quiet | gzip -9) > "${TMP_DIR}/overlay-${phase}.cpio.gz"
    cat "${INITRD}" "${TMP_DIR}/overlay-${phase}.cpio.gz" > "${out_initrd}"
}

run_qemu_phase() {
    local phase="$1"
    local log_file="${TMP_DIR}/qemu-${phase}.log"
    local combined_initrd="${TMP_DIR}/initrd-${phase}.img"
    build_test_initrd "${phase}" "${combined_initrd}"

    local accel_args=("-cpu" "max")
    if [[ -r /dev/kvm && -w /dev/kvm ]]; then
        accel_args=("-enable-kvm" "-cpu" "host")
    fi

    echo "[test-qemu] Booting QEMU (${phase}) with boot USB + hostile SATA + hostile NVMe + hostile 2nd USB + e1000 + virtio-net..."
    timeout 360 qemu-system-x86_64 \
        "${accel_args[@]}" \
        -m 2048 \
        -smp 2 \
        -nographic \
        -no-reboot \
        -kernel "${VMLINUZ}" \
        -initrd "${combined_initrd}" \
        -append "${PROD_APPEND} console=ttyS0 systemd.mask=getty@tty1.service" \
        -device qemu-xhci,id=xhci \
        -drive if=none,id=usb_boot,format=raw,file="${USB_IMG}" \
        -device usb-storage,bus=xhci.0,drive=usb_boot,serial=BOOTUSB001 \
        -drive if=none,id=usb_evil,format=raw,file="${USB2_IMG}" \
        -device usb-storage,bus=xhci.0,drive=usb_evil,serial=EVILUSB999 \
        -device ahci,id=ahci \
        -drive if=none,id=sata_evil,format=raw,file="${SATA_IMG}" \
        -device ide-hd,bus=ahci.0,drive=sata_evil \
        -drive if=none,id=nvme_evil,format=raw,file="${NVME_IMG}" \
        -device nvme,serial=EVILNVME,drive=nvme_evil \
        -netdev user,id=net0 -device e1000,netdev=net0 \
        -netdev user,id=net1 -device virtio-net-pci,netdev=net1 \
        > "${log_file}" 2>&1 || true

    echo "--- QEMU ${phase} verification output ---"
    awk '/=== E2E_START/,/Stopping .*sparrow-vaultd|=== E2E_ALL_PASSED/' "${log_file}" | head -n 120 || tail -n 60 "${log_file}"

    if ! grep -q "=== E2E_ALL_PASSED phase=${phase} ===" "${log_file}"; then
        echo "[test-qemu] FAILED in ${phase}! Boot & service diagnostics:" >&2
        grep -iE "usbguard|sparrow-usb|sparrow-vaultd|E2E_" "${log_file}" | tail -n 80 >&2
        exit 1
    fi
}

run_qemu_phase "boot1"
run_qemu_phase "boot2"

echo ""
echo "[test-qemu] SUCCESS: Full 2-boot QEMU air-gap, storage-lockdown, and LUKS2 persistence E2E verification PASSED!"
