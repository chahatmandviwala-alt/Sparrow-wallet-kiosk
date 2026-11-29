# Security Architecture & Threat Model

This document details the defense-in-depth controls implemented in **Sparrow Wallet Kiosk**, the threats it mitigates, and physical limitations users must still manage operationally.

---

## 1. Threat Model

### In-Scope Threats (Mitigated)
- **Accidental or malicious network exfiltration:** Wi-Fi, Ethernet, cellular/WWAN, USB tethering/RNDIS, and Bluetooth exfiltration channels.
- **Internal disk contamination / leakage:** Reading or writing host OS disks (NVMe, SATA, eMMC, SD cards), swap partitions, or hibernation files on the host machine.
- **Unauthorized external USB devices:** Plugging in secondary USB flash drives, external SSDs, smartphones (MTP/PTP), BadUSB composite storage devices, USB Wi-Fi/BT/Ethernet dongles, smartcards, or unintended USB hardware devices.
- **Unintended persistence of metadata/logs:** OS modifications, shell histories, `sparrow.log`, temporary files, or system configs leaking onto the USB drive.
- **Local kiosk escape:** Switching virtual terminals (`Ctrl+Alt+F2`), killing Xorg (`Ctrl+Alt+Backspace`), editing GRUB boot arguments (`e`/`c`), spawning terminals/browsers via `xdg-open` or Openbox shortcuts, or escalating via SUID binaries / `sudo`.
- **Cold-boot / post-session key exposure:** Leaving the decrypted LUKS2 mapping open in RAM when walking away or powering off.
- **Supply-chain tampering of Sparrow binaries:** Compromised mirrors or MITM downloads during ISO creation.

### Out-of-Scope Threats (Operational Mitigations Required)
- **Physical Evil-Maid tampering of the USB stick:** The ISO9660/EFI boot partitions on a USB flash drive are unencrypted by necessity so standard BIOS/UEFI firmware can boot them. While an attacker with physical access to your USB stick **cannot** read your wallets (protected by LUKS2 AES-256-XTS + Argon2id), they could replace the unencrypted ISO partition with a trojanized OS to capture your passphrase next time you boot. **Mitigation:** Keep the USB stick physically secured (or tamper-evident sealed) and verify its SHA-256 periodically on a trusted machine; also use Sparrow's own wallet encryption password and/or a multisig quorum so a single compromised machine cannot spend funds.
- **Compromised host BIOS/UEFI firmware or hardware implants:** Use a dedicated, physically inspected air-gapped machine (ideally with physical Wi-Fi/BT radio cards removed).
- **Acoustic / EM / optical side channels & shoulder surfing.**

---

## 2. Defense-in-Depth Control Matrix

### Layer 1: Supply-Chain Verification (`scripts/download-sparrow.sh`)
- Craig Raw's PGP public key is vendored in `keys/craigraw.asc` and its primary fingerprint (`D4D0D3202FC06849A257B38DE94618334C674B40`) is verified before every build.
- `gpgv` verifies `sparrow-<ver>-manifest.txt.asc` strictly against the vendored key.
- The tarball SHA-256 is verified against **both** the PGP-signed manifest and the pinned `SPARROW_TARBALL_SHA256` in `config/versions.env`.
- Sparrow's bundled hardware-wallet udev rules (`/opt/sparrowwallet/lib/runtime/conf/udev`) are removed during installation.

### Layer 2: Bootloader & Kernel Hardening
- **GRUB lockdown (`config/live-build/bootloaders/grub-pc/grub.cfg`):** Only a single `--unrestricted` kiosk entry is exposed; interactive editing (`e`) and GRUB shell (`c`) require a PBKDF2-locked `kiosk-locked` superuser with an unrecoverable random password.
- **Kernel boot flags:** `toram=filesystem.squashfs`, `nopersistence`, `noautologin`, `live-config.noroot`, `lockdown=integrity`, `slab_nomalloc`, `init_on_alloc=1`, `init_on_free=1`, `page_alloc.shuffle=1`, `pti=on`, `vsyscall=none`, `debugfs=off`, `ipv6.disable=1`, `sysrq_always_enabled=0`, and explicit `modprobe.blacklist=...`. Running the read-only SquashFS from RAM completely releases the boot USB block device for clean LUKS2 partitioning and `dm-crypt` attachment.
- **Physical module deletion (`0200-hardening-kernel-modules.hook.chroot`):** All `.ko*` files for networking, wireless, Bluetooth, SATA/ATA, NVMe, VMD, SD/MMC/card readers, Thunderbolt, FireWire, RAID/non-USB SCSI (strict allowlist keeping only `loop`, `scsi_mod`, `scsi_common`, `sd_mod`, and the `cdrom` symbol helper required by `isofs`), and non-kiosk filesystems (`vfat`, `exfat`, `ntfs3`, `btrfs`, `xfs`, `cifs`, `nfs`, `fuse`, etc.) are deleted from `/lib/modules/*`, `depmod -a` is re-run, and the initramfs is rebuilt and audited (`0500-initramfs-hardening.hook.chroot`) so forbidden drivers are absent even in early boot.
- **Sysctl hardening (`99-sparrow-kiosk.conf`):** Disables Magic SysRq, core dumps (`fs.suid_dumpable=0`, `kernel.core_pattern=|/bin/false`), `kexec`, unprivileged BPF, unprivileged user namespaces, `ptrace` (`yama.ptrace_scope=3`), and IPv6.
- **Firewall (`nftables.conf`):** Default-drop `input`, `forward`, and `output` chains permitting `lo` only.

### Layer 3: USB & Peripheral Confinement
- **`sparrow-usb-lockdown.py`** runs before `usbguard.service` and before the kiosk UI starts:
  1. Resolves the boot USB device (`idVendor`, `idProduct`, `serial`, `via-port`) either from `/run/live/medium` or (in `toram` mode) from the USB block disk carrying the `SPARROW_KIOSK` ISO9660 volume.
  2. Writes a strict `/etc/usbguard/rules.conf` (and enforces `0600` on `/etc/usbguard/usbguard-daemon.conf`) where:
     - Rule 1 allows ONLY the exact boot USB device.
     - Rule 2 explicitly `reject`s any device exposing Mass Storage (`08`), Wireless/Bluetooth (`e0`), CDC/Network (`02`, `0a`), SmartCard (`0b`), MTP/PTP Imaging (`06`), Printer (`07`), or Diagnostic (`dc`) interfaces — defeating composite BadUSB attacks.
     - Rule 3 allows UVC Webcams (`0e:01:*`, `0e:02:*`) for QR code scanning.
     - Rule 4 rejects Vendor-Specific (`ff:*:*`) devices (blocking proprietary dongles and USB hardware wallets).
     - Rules 5–6 allow USB Hubs (`09:00:*`) and pure HID Keyboards/Mice/Touchpads (`03:*`).
     - Rule 7 defaults to `block`.
  3. Immediately deauthorizes (`authorized=0`) any disallowed USB devices already connected at power-on.
  4. Runs `rfkill block all`.
- **Independent udev backup (`99-sparrow-kiosk-lockdown.rules`):** Independently deauthorizes any hotplugged USB wireless/network/smartcard/MTP/printer device or non-boot USB mass-storage device and restricts block device nodes to `0600 root:root`.

### Layer 4: Exclusive LUKS2 Persistence (`sparrow-vaultd.py`)
- Debian `live-boot` persistence is disabled (`nopersistence`) so untrusted `persistence.conf` files can never bind-mount arbitrary system directories or overlay `/`.
- All privileged storage and power operations live in a small, auditable root daemon (`sparrow-vaultd.py`) bound to `/run/sparrow-vault/vaultd.sock` (`0660 root:kiosk`, enforcing `SO_PEERCRED` UID checks) with `RestrictAddressFamilies=AF_UNIX AF_NETLINK` (blocking `AF_INET`/`AF_INET6` sockets at seccomp level while remaining in the host mount namespace so `/home/kiosk/wallet` mounts are visible to Sparrow), `MemoryDenyWriteExecute=yes`, `RestrictSUIDSGID=yes`, and `LockPersonality=yes`.
- `sparrow-vaultd.py` strictly verifies:
  - The target disk is the USB parent disk backing `/run/live/medium` (`/usb` bus check in sysfs).
  - The persistence partition is a LUKS2 container labeled `SPARROW_WALLET` containing an `ext4` filesystem.
  - Passphrases are passed solely over stdin to `cryptsetup` (never CLI arguments or temp files).
  - Decrypted volumes are mounted **exclusively at `/home/kiosk/wallet`** with `nodev,nosuid,noexec,noatime,errors=remount-ro` and permissions `0700 kiosk:kiosk`.
- **Cryptography:** LUKS2, `aes-xts-plain64` (512-bit XTS key = AES-256), `sha512`, `Argon2id` KDF (`--pbkdf-memory 262144`, `--iter-time 2000`, tuned for strong brute-force resistance while remaining unlockable on 1–2 GB legacy air-gapped laptops).
- **Clean key eviction:** Clicking **Lock Vault**, **Reboot**, or **Shutdown** (or triggering physical shutdown via `sparrow-ram-wipe.service`) cleanly terminates Sparrow (`SIGTERM` -> wait for H2 `.mv.db` flush), runs `sync`, unmounts `/home/kiosk/wallet`, runs `cryptsetup close sparrow-wallet` (wiping the volume key from kernel memory), deletes ephemeral RAM Sparrow state (`/home/kiosk/.sparrow`), and drops kernel page caches (`drop_caches=3`).

### Layer 5: User, X11, and Session Lockdown
- Zero SUID/SGID binaries on the entire root filesystem.
- No `sudo`, `ssh`, `curl`, `wget`, `udisks2`, `bluez`, `network-manager`, terminals, browsers, or editors installed.
- `kiosk` (UID 1000) has only `video` (webcam) and `render` (GPU) supplemental groups, locked password, and non-interactive login shell `/usr/lib/sparrow-kiosk/kiosk-login-shell`.
- `Xorg` runs rootless via `systemd-logind` with `-nolisten tcp`, `DontVTSwitch`, `DontZap`, and `DontZoom`.
- `Openbox` removes all desktop right-click menus and launcher/terminal keybindings.
- `/usr/bin/xdg-open` is replaced with a no-op stub.
- Sleep, suspend, and hibernate systemd targets are masked so decrypted RAM is never written to storage or left live unattended.
