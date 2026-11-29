#!/usr/bin/env bash
# Sparrow Wallet Kiosk — USB Flasher & LUKS2 Encrypted Persistence Provisioner
#
# Flashes the hybrid BIOS+UEFI ISO to a target USB flash drive and creates a
# LUKS2 encrypted persistence partition (label: SPARROW_WALLET, AES-256-XTS +
# Argon2id, ext4) on the remaining USB space. Inside the kiosk, this partition
# is mounted EXCLUSIVELY at /home/kiosk/wallet.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../config/versions.env
source "${REPO_ROOT}/config/versions.env"

ISO_PATH=""
TARGET_DEV=""
SKIP_PERSISTENCE=0
ASSUME_YES=0
PASS_FILE=""

usage() {
    cat <<EOF
Usage: sudo $(basename "$0") --iso <path-to-iso> --device </dev/sdX> [options]

Required:
  --iso <file>         Path to built Sparrow Kiosk ISO (e.g. out/${ISO_OUTPUT_NAME})
  --device </dev/sdX>  Target whole USB block device (ALL DATA WILL BE ERASED)

Options:
  --no-persistence     Flash hybrid ISO only (you can still create LUKS2 persistence on first boot)
  --passphrase-file F  Read LUKS2 passphrase from file F (non-interactive / testing only)
  --yes                Skip interactive confirmation prompt
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --iso) ISO_PATH="$2"; shift 2 ;;
        --device) TARGET_DEV="$2"; shift 2 ;;
        --no-persistence) SKIP_PERSISTENCE=1; shift ;;
        --passphrase-file) PASS_FILE="$2"; shift 2 ;;
        --yes) ASSUME_YES=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
    esac
done

if [[ "$(id -u)" -ne 0 ]]; then
    echo "[flash-usb] ERROR: Must be run as root (sudo)." >&2
    exit 1
fi

if [[ -z "${ISO_PATH}" || -z "${TARGET_DEV}" ]]; then
    usage >&2
    exit 1
fi

if [[ ! -f "${ISO_PATH}" ]]; then
    echo "[flash-usb] ERROR: ISO not found: ${ISO_PATH}" >&2
    exit 1
fi

if [[ ! -b "${TARGET_DEV}" ]]; then
    echo "[flash-usb] ERROR: Not a block device: ${TARGET_DEV}" >&2
    exit 1
fi

# Safety checks: refuse to flash a partition or a system root disk
DEV_TYPE="$(lsblk -dn -o TYPE "${TARGET_DEV}" 2>/dev/null || true)"
if [[ "${DEV_TYPE}" != "disk" && "${DEV_TYPE}" != "loop" ]]; then
    echo "[flash-usb] ERROR: ${TARGET_DEV} is type '${DEV_TYPE}', expected whole disk (e.g. /dev/sdb)." >&2
    exit 1
fi

ROOT_DISK="$(lsblk -no PKNAME "$(findmnt -n -o SOURCE /)" 2>/dev/null | head -n 1 || true)"
if [[ -n "${ROOT_DISK}" && "/dev/${ROOT_DISK}" == "${TARGET_DEV}" ]]; then
    echo "[flash-usb] REFUSING to overwrite your OS root disk ${TARGET_DEV}!" >&2
    exit 1
fi

# Verify required tools
for bin in dd sfdisk partx blkid udevadm; do
    command -v "${bin}" >/dev/null 2>&1 || { echo "[flash-usb] Missing tool: ${bin}" >&2; exit 1; }
done
if [[ "${SKIP_PERSISTENCE}" -eq 0 ]]; then
    for bin in cryptsetup mkfs.ext4 python3; do
        command -v "${bin}" >/dev/null 2>&1 || { echo "[flash-usb] Missing tool: ${bin}" >&2; exit 1; }
    done
fi

echo "================================================================"
echo "  Sparrow Wallet Kiosk — USB Flasher"
echo "================================================================"
echo "  ISO:         ${ISO_PATH} ($(du -h "${ISO_PATH}" | awk '{print $1}'))"
echo "  Target Disk: ${TARGET_DEV}"
lsblk -o NAME,SIZE,TRAN,MODEL,MOUNTPOINT "${TARGET_DEV}"
echo "  Persistence: $([[ "${SKIP_PERSISTENCE}" -eq 0 ]] && echo "LUKS2 AES-256-XTS + Argon2id -> /home/kiosk/wallet" || echo "Disabled (ISO only)")"
echo "================================================================"

if [[ "${ASSUME_YES}" -ne 1 ]]; then
    read -r -p "ALL DATA on ${TARGET_DEV} will be permanently destroyed. Type 'FLASH' to continue: " confirm
    if [[ "${confirm}" != "FLASH" ]]; then
        echo "[flash-usb] Aborted."
        exit 1
    fi
fi

# Unmount any existing partitions on the target device
while read -r part mp; do
    if [[ -n "${mp}" ]]; then
        echo "[flash-usb] Unmounting ${part} (${mp})..."
        umount "${part}"
    fi
done < <(lsblk -ln -o PATH,MOUNTPOINT "${TARGET_DEV}" | tail -n +2)

# Step 1: Write hybrid ISO image directly to USB device
echo "[flash-usb] Writing hybrid ISO to ${TARGET_DEV}..."
dd if="${ISO_PATH}" of="${TARGET_DEV}" bs=4M status=progress conv=fsync
sync

# Inform kernel of the ISO partition table
partx -u "${TARGET_DEV}" 2>/dev/null || blockdev --rereadpt "${TARGET_DEV}" 2>/dev/null || true
udevadm settle --timeout=10

if [[ "${SKIP_PERSISTENCE}" -eq 1 ]]; then
    echo "[flash-usb] Done! Boot from ${TARGET_DEV} (you can also initialize LUKS2 persistence on first boot)."
    exit 0
fi

# Step 2: Calculate trailing unallocated space after the ISO partitions
GEOM_JSON="$(python3 - "${TARGET_DEV}" <<'PY'
import json, subprocess, sys
from pathlib import Path

dev = sys.argv[1]
name = Path(dev).name
total_sectors = int(Path(f"/sys/block/{name}/size").read_text().strip())
res = subprocess.run(["sfdisk", "-J", dev], check=True, stdout=subprocess.PIPE)
pt = json.loads(res.stdout.decode())["partitiontable"]
label = pt.get("label", "dos")
parts = pt.get("partitions", [])

max_end = 0
used = set()
for idx, p in enumerate(parts, start=1):
    end = int(p["start"]) + int(p["size"])
    if end > max_end:
        max_end = end
    node = p.get("node", "")
    suf = node.replace(dev, "").lstrip("p")
    used.add(int(suf) if suf.isdigit() else idx)

align = 2048
start_sector = ((max_end + align) // align) * align
usable_end = total_sectors - (34 if label == "gpt" else 0)
free_sectors = max(0, usable_end - start_sector)
free_mb = (free_sectors * 512) // (1024 * 1024)
max_parts = 4 if label == "dos" else 128
next_num = next((n for n in range(1, max_parts + 1) if n not in used), None)

print(json.dumps({
    "label": label,
    "start_sector": start_sector,
    "free_mb": free_mb,
    "next_part_num": next_num,
}))
PY
)"

LABEL="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["label"])' "${GEOM_JSON}")"
START_SECTOR="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["start_sector"])' "${GEOM_JSON}")"
FREE_MB="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["free_mb"])' "${GEOM_JSON}")"
PART_NUM="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["next_part_num"] or "")' "${GEOM_JSON}")"

if [[ -z "${PART_NUM}" || "${FREE_MB}" -lt 64 ]]; then
    echo "[flash-usb] ERROR: Insufficient free space on ${TARGET_DEV} (${FREE_MB} MiB; need >= 64 MiB)." >&2
    exit 1
fi

echo "[flash-usb] Creating LUKS2 persistence partition #${PART_NUM} (${FREE_MB} MiB, table=${LABEL})..."
if [[ "${LABEL}" == "gpt" ]]; then
    sgdisk -e "${TARGET_DEV}" >/dev/null
    PART_TYPE="0FC63DAF-8483-4772-8E79-3D69D8477DE4"
else
    PART_TYPE="83"
fi

printf '%s,,%s\n' "${START_SECTOR}" "${PART_TYPE}" | sfdisk --append --no-reread --force "${TARGET_DEV}" >/dev/null
udevadm settle --timeout=10

# Handle both /dev/sdX4 and /dev/loop0p4 naming conventions
if [[ "${TARGET_DEV}" =~ [0-9]$ ]]; then
    VAULT_PART="${TARGET_DEV}p${PART_NUM}"
else
    VAULT_PART="${TARGET_DEV}${PART_NUM}"
fi

if [[ ! -b "${VAULT_PART}" ]]; then
    partx --update --nr "${PART_NUM}" "${TARGET_DEV}" 2>/dev/null || partx --add --nr "${PART_NUM}" "${TARGET_DEV}"
    udevadm settle --timeout=10
fi

if [[ ! -b "${VAULT_PART}" ]]; then
    echo "[flash-usb] ERROR: Partition node ${VAULT_PART} did not appear." >&2
    exit 1
fi

# Collect LUKS2 passphrase securely
PASSPHRASE=""
if [[ -n "${PASS_FILE}" ]]; then
    PASSPHRASE="$(cat "${PASS_FILE}")"
else
    while true; do
        read -r -s -p "Enter new LUKS2 passphrase for ${VAULT_LUKS_LABEL} (min 12 chars): " pw1
        echo
        if [[ "${#pw1}" -lt 12 ]]; then
            echo "Passphrase must be at least 12 characters."
            continue
        fi
        read -r -s -p "Confirm LUKS2 passphrase: " pw2
        echo
        if [[ "${pw1}" != "${pw2}" ]]; then
            echo "Passphrases do not match. Try again."
            continue
        fi
        PASSPHRASE="${pw1}"
        unset pw1 pw2
        break
    done
fi

MAPPER_TMP="sparrow-flash-$$"
MNT_TMP="$(mktemp -d)"

cleanup() {
    set +e
    if mountpoint -q "${MNT_TMP}" 2>/dev/null; then
        umount "${MNT_TMP}"
    fi
    rmdir "${MNT_TMP}" 2>/dev/null
    if [[ -e "/dev/mapper/${MAPPER_TMP}" ]]; then
        cryptsetup close "${MAPPER_TMP}"
    fi
    unset PASSPHRASE
}
trap cleanup EXIT

echo "[flash-usb] Formatting ${VAULT_PART} with LUKS2 (AES-256-XTS + Argon2id)..."
printf '%s' "${PASSPHRASE}" | cryptsetup luksFormat \
    --batch-mode \
    --type luks2 \
    --cipher aes-xts-plain64 \
    --key-size 512 \
    --hash sha512 \
    --pbkdf argon2id \
    --pbkdf-memory 262144 \
    --pbkdf-parallel 4 \
    --iter-time 2000 \
    --label "${VAULT_LUKS_LABEL}" \
    --subsystem "${VAULT_LUKS_SUBSYSTEM}" \
    --key-file - \
    "${VAULT_PART}"

echo "[flash-usb] Creating ext4 filesystem inside encrypted vault..."
printf '%s' "${PASSPHRASE}" | cryptsetup open --type luks2 --key-file - "${VAULT_PART}" "${MAPPER_TMP}"
mkfs.ext4 -F -q -L "${VAULT_LUKS_LABEL}" -m 1 -O metadata_csum "/dev/mapper/${MAPPER_TMP}"

# Initialize directory permissions matching kiosk UID/GID 1000:1000
mount -t ext4 -o nodev,nosuid,noexec "/dev/mapper/${MAPPER_TMP}" "${MNT_TMP}"
chown 1000:1000 "${MNT_TMP}"
chmod 0700 "${MNT_TMP}"
sync
umount "${MNT_TMP}"
cryptsetup close "${MAPPER_TMP}"

echo ""
echo "[flash-usb] SUCCESS!"
echo "  Bootable USB:      ${TARGET_DEV}"
echo "  Encrypted Vault:   ${VAULT_PART} (LUKS2 label=${VAULT_LUKS_LABEL}, ${FREE_MB} MiB)"
echo "  Exclusive Mount:   ${KIOSK_WALLET_DIR} (unlocked at boot inside kiosk)"
echo ""
lsblk -o NAME,SIZE,FSTYPE,LABEL "${TARGET_DEV}"
