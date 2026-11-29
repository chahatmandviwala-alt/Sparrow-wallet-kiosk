FROM debian:trixie-slim

ENV DEBIAN_FRONTEND=noninteractive

# Install Debian live-build toolchain and verification tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    live-build \
    debootstrap \
    squashfs-tools \
    xorriso \
    isolinux \
    syslinux-common \
    grub-pc-bin \
    grub-efi-amd64-bin \
    grub-efi-ia32-bin \
    grub-common \
    mtools \
    dosfstools \
    ca-certificates \
    curl \
    gpg \
    gpgv \
    tar \
    gzip \
    xz-utils \
    coreutils \
    findutils \
    util-linux \
    fdisk \
    gdisk \
    cryptsetup \
    e2fsprogs \
    python3 \
    procps \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
