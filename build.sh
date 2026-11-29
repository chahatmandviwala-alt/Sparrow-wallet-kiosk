#!/usr/bin/env bash
# Sparrow Wallet Kiosk — Reproducible Debian 13 (Trixie) ISO Builder
# Builds a hybrid BIOS + UEFI x86_64 bootable ISO inside Docker (default) or natively on Debian.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=config/versions.env
source "${SCRIPT_DIR}/config/versions.env"

MODE="docker"
CLEAN_FIRST=0
IMAGE_NAME="sparrow-kiosk-builder"
OUT_DIR="${SCRIPT_DIR}/out"
BUILD_DIR="${SCRIPT_DIR}/build"
CACHE_DIR="${SCRIPT_DIR}/cache/sparrow"

usage() {
    cat <<EOF
Usage: $(basename "$0") [options]

Options:
  --docker       Build inside Debian Trixie Docker container (default)
  --native       Build natively on a Debian host (requires root + live-build)
  --clean        Remove previous build/ directory before building
  -h, --help     Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --docker) MODE="docker"; shift ;;
        --native) MODE="native"; shift ;;
        --clean)  CLEAN_FIRST=1; shift ;;
        --workdir) BUILD_DIR="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
    esac
done

# Step 1: Download & cryptographically verify upstream Sparrow Wallet release
"${SCRIPT_DIR}/scripts/download-sparrow.sh" "${CACHE_DIR}"

mkdir -p "${OUT_DIR}"

if [[ "${CLEAN_FIRST}" -eq 1 ]]; then
    echo "[build] Cleaning previous build directory..."
    rm -rf "${BUILD_DIR}"
fi

run_live_build() {
    local workdir="$1"
    local sparrow_tarball="$2"
    local out_iso="$3"

    rm -rf "${workdir}"
    mkdir -p "${workdir}"
    cp -a "${SCRIPT_DIR}/config/live-build/." "${workdir}/"

    # Stage verified Sparrow tarball outside /tmp (live-build normal hook 8070 cleans /tmp before live hooks run)
    mkdir -p "${workdir}/config/includes.chroot/var/cache/sparrow-stage"
    cp -f "${sparrow_tarball}" "${workdir}/config/includes.chroot/var/cache/sparrow-stage/sparrowwallet.tar.gz"

    # Strip any local Python bytecode caches so they never enter the squashfs
    find "${workdir}" -type d -name '__pycache__' -exec rm -rf {} +

    # Guarantee executable permissions on live-build auto scripts and hooks
    chmod 0755 "${workdir}/auto/config"
    chmod 0755 "${workdir}/hooks/live/"*.hook.chroot
    chmod 0755 "${workdir}/includes.chroot/etc/initramfs-tools/hooks/sparrow-kiosk-initramfs"
    chmod 0755 \
        "${workdir}/includes.chroot/usr/lib/sparrow-kiosk/"*.py \
        "${workdir}/includes.chroot/usr/lib/sparrow-kiosk/"*.sh \
        "${workdir}/includes.chroot/usr/lib/sparrow-kiosk/kiosk-login-shell" \
        "${workdir}/includes.chroot/usr/bin/sparrow-kiosk-launch"

    # Move live-build subdirectories into standard config/ tree expected by `lb`
    mkdir -p "${workdir}/config"
    for item in package-lists hooks bootloaders includes.chroot; do
        if [[ -d "${workdir}/${item}" ]]; then
            cp -a "${workdir}/${item}" "${workdir}/config/"
            rm -rf "${workdir}/${item}"
        fi
    done

    pushd "${workdir}" >/dev/null
    echo "[build] Running lb config..."
    lb config

    echo "[build] Running lb build (Debian ${DEBIAN_SUITE} ${DEBIAN_ARCH}, Sparrow ${SPARROW_VERSION})..."
    lb build

    local built_iso
    built_iso="$(find "${workdir}" -maxdepth 1 \( -name '*.hybrid.iso' -o -name '*.iso' \) | head -n 1)"
    if [[ -z "${built_iso}" || ! -f "${built_iso}" ]]; then
        echo "[build] FATAL: live-build finished but no ISO image was found!" >&2
        exit 1
    fi

    mv -f "${built_iso}" "${out_iso}"
    popd >/dev/null

    (
        cd "$(dirname "${out_iso}")"
        sha256sum "$(basename "${out_iso}")" > "$(basename "${out_iso}").sha256"
    )
    echo "[build] SUCCESS: Built ${out_iso}"
    cat "${out_iso}.sha256"
}

if [[ "${MODE}" == "native" ]]; then
    if [[ "$(id -u)" -ne 0 ]]; then
        echo "[build] ERROR: --native mode requires root privileges." >&2
        exit 1
    fi
    run_live_build "${BUILD_DIR}/lb" "${CACHE_DIR}/${SPARROW_TARBALL}" "${OUT_DIR}/${ISO_OUTPUT_NAME}"
else
    if ! command -v docker >/dev/null 2>&1; then
        echo "[build] ERROR: docker not found. Install Docker or run with --native on Debian." >&2
        exit 1
    fi
    echo "[build] Building/verifying Docker builder image (${IMAGE_NAME})..."
    docker build -t "${IMAGE_NAME}" -f "${SCRIPT_DIR}/docker/Dockerfile" "${SCRIPT_DIR}/docker"

    echo "[build] Launching privileged Debian live-build container..."
    docker run --rm --privileged \
        -v "${SCRIPT_DIR}:/workspace" \
        -e "HOST_UID=$(id -u)" \
        -e "HOST_GID=$(id -g)" \
        "${IMAGE_NAME}" \
        bash -euo pipefail -c '
            /workspace/build.sh --native --workdir /var/tmp/sparrow-lb
            chown -R "${HOST_UID}:${HOST_GID}" /workspace/out /workspace/cache
            rm -rf /var/tmp/sparrow-lb
        '
fi
