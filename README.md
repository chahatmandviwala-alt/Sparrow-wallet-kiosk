# Sparrow Wallet Kiosk

A Debian 13 (Trixie) **USB-bootable, completely air-gapped, locked-down kiosk OS** for [Sparrow Bitcoin Wallet](https://github.com/sparrowwallet/sparrow), featuring **LUKS2 encrypted persistence scoped exclusively to `/home/kiosk/wallet`**.

Built for cold-storage key generation, multisig vault administration, and air-gapped PSBT signing via QR codes — with zero networking, zero Bluetooth, zero internal/external storage access, and zero interactive shell escape paths.

---

## Core Security Properties

| Layer | Enforcement Mechanism |
| --- | --- |
| **Upstream Supply Chain** | Sparrow Wallet (`2.5.7`) tarball is cryptographically verified at build time against Craig Raw's vendored PGP key (`keys/craigraw.asc`, fingerprint `D4D0D3202FC06849A257B38DE94618334C674B40`) using `gpgv` **and** a pinned SHA-256 digest. |
| **Zero Networking** | All Ethernet, Wi-Fi, WWAN, USB-Ethernet/RNDIS, and wireless protocol kernel modules (`drivers/net`, `net/wireless`, `net/mac80211`, etc.) and wireless firmware are **physically deleted** from both rootfs and initramfs, blacklisted via `modprobe.d` + kernel cmdline, `rfkill`-blocked, and backed by a default-drop `nftables` firewall (loopback only, IPv6 disabled). |
| **Zero Bluetooth** | All Bluetooth drivers (`drivers/bluetooth`, `net/bluetooth`), firmware, and `bluez` packages are absent/removed and `rfkill`-blocked. |
| **Internal Storage Blocked** | All SATA/AHCI (`drivers/ata`), NVMe (`drivers/nvme`), Intel VMD, SD/MMC/eMMC/card readers (`drivers/mmc`, `cardreader`), Thunderbolt, FireWire, RAID/HBA, and non-USB block drivers are **physically deleted** from both rootfs and initramfs. Non-kiosk filesystems (`vfat`, `exfat`, `ntfs3`, `btrfs`, `xfs`, `cifs`, `nfs`, `fuse`, etc.) are also removed. |
| **External Storage Blocked** | `sparrow-usb-lockdown.py` dynamically identifies the exact physical boot USB device (VID:PID + serial + port) at early boot, generates a strict `usbguard` policy, deauthorizes any other attached USB mass storage, and enforces a second independent `udev` block rule. |
| **Strict Peripheral Allowlist** | Only the **boot USB drive**, **USB hubs**, **keyboards/mice/touchpads (HID)**, and **UVC webcams (V4L2)** for air-gapped QR code scanning are permitted. USB flash drives, external SSDs, phones (MTP), network/BT dongles, smartcards, and USB hardware wallets are blocked. |
| **Exclusive LUKS2 Persistence** | Debian `live-boot` persistence is explicitly disabled (`nopersistence`). Instead, an audited privilege-separated daemon (`sparrow-vaultd.py`) unlocks a LUKS2 (`AES-256-XTS`, 512-bit key, `Argon2id`) ext4 partition labeled `SPARROW_WALLET` **strictly on the boot USB drive** and mounts it with `nodev,nosuid,noexec,noatime,errors=remount-ro` **exclusively at `/home/kiosk/wallet`**. All other OS state, Sparrow config, and logs live in RAM (`tmpfs`) and vanish on lock or power-off. |
| **Zero Privilege Escalation / Kiosk Lockdown** | Root account locked (`/usr/sbin/nologin`); `sudo`, `ssh`, `curl`, `wget`, `udisks2`, terminals, browsers, and file managers are absent; **zero SUID/SGID binaries** exist on the rootfs; GRUB editing (`e`) and command line (`c`) are locked via PBKDF2 superuser; Xorg disables VT switching (`DontVTSwitch`) and zap (`DontZap`); `getty@tty2..6`, rescue/emergency shells, and suspend/hibernate targets are masked. |

---

## Architecture Overview

```text
+-----------------------------------------------------------------------------+
|  Hybrid BIOS + UEFI Bootable USB Stick                                      |
|  +---------------------------+-------------------+------------------------+ |
|  | Part 1: ISO9660 Read-Only | Part 2: EFI ESP   | Part 3: LUKS2 Vault    | |
|  | Debian 13 Live SquashFS   | GRUB UEFI Loader  | Label: SPARROW_WALLET  | |
|  +---------------------------+-------------------+-----------+------------+ |
+--------------------------------------------------------------|--------------+
                                                               |
                        Unlocked ONLY by sparrow-vaultd        |
                        (verified boot USB parent disk)        v
+-----------------------------------------------------------------------------+
|  In-Memory Live Kiosk OS (RAM Overlay — No Disk Writes Outside Wallet Dir)  |
|                                                                             |
|  [sparrow-usb-lockdown] -> USBGuard (Boot USB + HID + UVC Cam ONLY)         |
|  [nftables]             -> Drop-All (Loopback Only, 0 NIC/BT Modules)       |
|  [sparrow-vaultd (root)]<- Unix Socket (0660, SO_PEERCRED: kiosk only) ->   |
|                            [Xorg Rootless + Openbox + Top Bar + Vault UI]   |
|                                               |                             |
|                                               v                             |
|                      Sparrow Wallet 2.5.7 (OFFLINE mode)                    |
|                      - Config & logs: /home/kiosk/.sparrow (RAM tmpfs)      |
|                      - Wallets ONLY:  /home/kiosk/wallet  (LUKS2 ext4)      |
+-----------------------------------------------------------------------------+
```

---

## Prerequisites

- **Building (recommended):** Docker (Linux, macOS, or WSL2) with privileged container support (required by Debian `live-build`), or a native Debian 13 host with `live-build` installed.
- **Flashing with LUKS2 persistence:** Linux host with `cryptsetup`, `sfdisk`, `partx`, `e2fsprogs`, and `python3` (or flash the raw ISO with any tool like `dd`, BalenaEtcher, or Rufus in DD mode and initialize LUKS2 persistence on first boot inside the kiosk).
- **Target hardware:** Any x86_64 (amd64) PC or laptop supporting Legacy BIOS or UEFI USB boot (recommended: >= 2 GB RAM, USB drive >= 4 GB, optional built-in or USB UVC webcam for QR signing).

---

## Quick Start

### 1. Build the Hybrid Bootable ISO

```bash
# Downloads & PGP+SHA256 verifies Sparrow Wallet 2.5.7, then builds the Debian 13 ISO in Docker
make build
```

Or invoke directly:

```bash
./build.sh --docker
```

Output artifacts are written to `out/`:
- `out/sparrow-kiosk-2.5.7-amd64.iso`
- `out/sparrow-kiosk-2.5.7-amd64.iso.sha256`

You can also build and download the ISO directly on GitHub via **Actions -> Build ISO -> Run workflow** (`.github/workflows/build-iso.yml`), or push/publish a `v*` tag to automatically build and attach the ISO and `.sha256` to the GitHub Release.

### 2. Audit & Test the Built ISO (Optional)

```bash
# Run Python unit tests (sparrow-vaultd & USB lockdown policy)
make test-unit

# Run static security & integrity audit against the built ISO
make verify

# Run full 2-boot QEMU end-to-end verification (requires qemu-system-x86_64)
# Boots ISO via emulated USB alongside hostile SATA, NVMe, 2nd USB, e1000, and virtio-net devices
make test-qemu
```

### 3. Flash to a USB Drive

You have **two ways** to provision the LUKS2 encrypted persistence partition:

#### Option A: Companion `flash-usb.sh` Script (Pre-provisioned LUKS2)

```bash
# Identify your USB drive first (e.g. /dev/sdb — double-check with lsblk!)
lsblk -o NAME,SIZE,TRAN,MODEL

# Flash hybrid ISO + create & format LUKS2 SPARROW_WALLET partition on remaining space
sudo ./scripts/flash-usb.sh \
  --iso out/sparrow-kiosk-2.5.7-amd64.iso \
  --device /dev/sdX
```

#### Option B: Flash Raw ISO + In-Kiosk First-Boot LUKS2 Setup

Write the ISO directly to a USB stick using `dd`, BalenaEtcher, or Rufus (**DD Image mode**):

```bash
sudo dd if=out/sparrow-kiosk-2.5.7-amd64.iso of=/dev/sdX bs=4M status=progress conv=fsync
```

On first boot, the kiosk detects the unallocated space remaining on the boot USB drive and displays the **Initialize Encrypted Wallet Persistence (LUKS2)** screen. Choose a strong passphrase (>= 12 characters), and the kiosk creates Partition 3, formats it with LUKS2 (`AES-256-XTS` + `Argon2id`) + `ext4`, mounts it at `/home/kiosk/wallet`, and launches Sparrow automatically.

---

## Daily Air-Gapped Workflow

1. **Boot from USB** (BIOS or UEFI; disable Secure Boot if your firmware only trusts Microsoft-signed bootloaders).
2. **Unlock Vault:** Enter your LUKS2 passphrase at the fullscreen unlock screen. (You may also select **RAM-Only** to run ephemereally without persisting any wallets.)
3. **Verify Status Bar & Display Scale:** Confirm the top bar shows:
   - Green **`AIR-GAPPED`** pill (verified live: 0 non-loopback network interfaces, 0 Bluetooth adapters)
   - Green **`VAULT UNLOCKED (LUKS2)`** pill (exclusive persistence mounted at `/home/kiosk/wallet`)
   - **`QR CAM`** when a UVC webcam is present
   - **Display scale button (`150%`, etc.):** The kiosk automatically detects your screen resolution/DPI on boot and scales both the kiosk UI and Sparrow Wallet. Click the percentage button at any time to cycle scaling live.
4. **Create / Open Wallets:** Sparrow launches in `OFFLINE` mode with its wallets directory locked to `/home/kiosk/wallet`. All wallets created or saved there persist encrypted on Partition 3 of your USB stick.
5. **Sign Air-Gapped PSBTs via QR:**
   - On your online watch-only machine, export an unsigned PSBT as an animated QR code (UR / BBQR).
   - In the kiosk, open the camera scanner (`File -> Open Transaction -> Scan QR`) using your webcam, verify every output/address/fee, sign, and display the signed transaction QR back to your online machine to broadcast.
6. **Lock or Shut Down Cleanly:**
   - Click **Lock Vault** to cleanly terminate Sparrow, flush & unmount `/home/kiosk/wallet`, run `cryptsetup close` (evicting the LUKS volume key from RAM), and return to the passphrase screen.
   - Click **Shutdown** or **Reboot** (or press the physical power button) to perform the same clean vault teardown before powering off.

---

## Repository Structure

```text
├── build.sh                     # Main ISO builder (Docker or native Debian live-build)
├── Makefile                     # Build, audit, unit test, QEMU E2E test, and flash targets
├── SECURITY.md                  # Threat model, defense-in-depth controls, and limitations
├── config/
│   ├── versions.env             # Pinned Sparrow version, SHA-256, GPG fingerprint, Debian suite
│   └── live-build/              # Debian 13 (Trixie) live-build configuration
│       ├── auto/config          # live-build options & hardened kernel cmdline
│       ├── bootloaders/grub-pc/ # PBKDF2-locked GRUB config for BIOS & UEFI
│       ├── package-lists/       # Minimal curated package list (--apt-recommends=false)
│       ├── hooks/live/          # Sparrow install, kernel module removal, OS lockdown, initramfs rebuild
│       └── includes.chroot/     # Systemd units, modprobe/sysctl/udev/nftables/USBGuard, vaultd, GTK3 UI
├── docker/Dockerfile            # Reproducible Debian Trixie build environment
├── keys/craigraw.asc            # Vendored Craig Raw PGP public key
├── scripts/
│   ├── download-sparrow.sh      # PGP (gpgv) + SHA-256 verified Sparrow downloader
│   ├── flash-usb.sh             # Host USB flasher + LUKS2 SPARROW_WALLET partition creator
│   └── verify-iso.sh            # Static security auditor for built ISO images
└── tests/
    ├── test_display_scale.py    # Unit tests for automatic HiDPI & live display scaling
    ├── test_kiosk_ui.py         # Regression tests for Openbox clicks, kiosk bar & touchpad config
    ├── test_vaultd.py           # Unit tests for LUKS2 vault daemon security invariants
    ├── test_usb_lockdown.py     # Unit tests for USBGuard rule generation & device policy
    └── test_qemu_e2e.sh         # Full 2-boot QEMU runtime verification harness
```

---

## Updating Sparrow Wallet

1. Update `SPARROW_VERSION` and `SPARROW_TARBALL_SHA256` in [`config/versions.env`](config/versions.env).
2. Run `make build` — `scripts/download-sparrow.sh` will refuse to build unless the new upstream manifest carries a valid PGP signature from Craig Raw's pinned key **and** matches the pinned SHA-256 hash.

---

## License

Licensed under the [Apache License 2.0](LICENSE) (matching Sparrow Wallet).
