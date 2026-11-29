#!/usr/bin/env bash
# Download and cryptographically verify upstream Sparrow Wallet release tarball
# using Craig Raw's pinned PGP key (keys/craigraw.asc) and pinned SHA-256 hash.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# shellcheck source=../config/versions.env
source "${REPO_ROOT}/config/versions.env"

CACHE_DIR="${1:-${REPO_ROOT}/cache/sparrow}"
KEY_FILE="${REPO_ROOT}/keys/craigraw.asc"

mkdir -p "${CACHE_DIR}"

TARBALL_PATH="${CACHE_DIR}/${SPARROW_TARBALL}"
MANIFEST_PATH="${CACHE_DIR}/${SPARROW_MANIFEST}"
MANIFEST_ASC_PATH="${CACHE_DIR}/${SPARROW_MANIFEST_ASC}"

download_if_missing() {
    local url="$1"
    local dest="$2"
    if [[ ! -f "${dest}" ]]; then
        echo "[download-sparrow] Fetching ${url} ..."
        curl -fL --retry 3 --retry-delay 2 --proto '=https' --tlsv1.2 -o "${dest}.tmp" "${url}"
        mv "${dest}.tmp" "${dest}"
    else
        echo "[download-sparrow] Using cached ${dest}"
    fi
}

download_if_missing "${SPARROW_RELEASE_URL}/${SPARROW_MANIFEST}" "${MANIFEST_PATH}"
download_if_missing "${SPARROW_RELEASE_URL}/${SPARROW_MANIFEST_ASC}" "${MANIFEST_ASC_PATH}"
download_if_missing "${SPARROW_RELEASE_URL}/${SPARROW_TARBALL}" "${TARBALL_PATH}"

# Step 1: Verify pinned GPG key fingerprint and build an isolated keyring for gpgv
TMP_GNUPG="$(mktemp -d)"
trap 'rm -rf "${TMP_GNUPG}"' EXIT
chmod 700 "${TMP_GNUPG}"

echo "[download-sparrow] Verifying vendored PGP key fingerprint (${SPARROW_GPG_FINGERPRINT}) ..."
IMPORTED_FPR="$(gpg --homedir "${TMP_GNUPG}" --show-keys --with-colons "${KEY_FILE}" 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')"
if [[ "${IMPORTED_FPR}" != "${SPARROW_GPG_FINGERPRINT}" ]]; then
    echo "[download-sparrow] FATAL: PGP key fingerprint mismatch!" >&2
    echo "  Expected: ${SPARROW_GPG_FINGERPRINT}" >&2
    echo "  Got:      ${IMPORTED_FPR}" >&2
    exit 1
fi

gpg --dearmor < "${KEY_FILE}" > "${TMP_GNUPG}/trusted.gpg"

echo "[download-sparrow] Verifying PGP signature on ${SPARROW_MANIFEST} with gpgv ..."
gpgv --keyring "${TMP_GNUPG}/trusted.gpg" "${MANIFEST_ASC_PATH}" "${MANIFEST_PATH}"

# Step 2: Verify SHA-256 from signed manifest matches BOTH pinned hash and downloaded file
MANIFEST_SHA256="$(awk -v file="*${SPARROW_TARBALL}" '$2 == file || $2 == substr(file, 2) { print $1 }' "${MANIFEST_PATH}")"
if [[ -z "${MANIFEST_SHA256}" ]]; then
    echo "[download-sparrow] FATAL: ${SPARROW_TARBALL} not listed in ${SPARROW_MANIFEST}" >&2
    exit 1
fi

if [[ "${MANIFEST_SHA256}" != "${SPARROW_TARBALL_SHA256}" ]]; then
    echo "[download-sparrow] FATAL: Manifest SHA-256 does not match pinned SPARROW_TARBALL_SHA256!" >&2
    echo "  Pinned:   ${SPARROW_TARBALL_SHA256}" >&2
    echo "  Manifest: ${MANIFEST_SHA256}" >&2
    exit 1
fi

ACTUAL_SHA256="$(sha256sum "${TARBALL_PATH}" | awk '{print $1}')"
if [[ "${ACTUAL_SHA256}" != "${SPARROW_TARBALL_SHA256}" ]]; then
    echo "[download-sparrow] FATAL: Downloaded tarball SHA-256 mismatch!" >&2
    echo "  Expected: ${SPARROW_TARBALL_SHA256}" >&2
    echo "  Actual:   ${ACTUAL_SHA256}" >&2
    rm -f "${TARBALL_PATH}"
    exit 1
fi

echo "[download-sparrow] SUCCESS: Verified ${SPARROW_TARBALL} (PGP + SHA-256 ${ACTUAL_SHA256})"
