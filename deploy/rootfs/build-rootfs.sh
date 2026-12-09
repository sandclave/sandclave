#!/usr/bin/env bash
set -euo pipefail

# Build and export the slim Debian FHS base rootfs directory for gVisor /
# microsandbox workers (environments.<name>.rootfs or worker -default-rootfs).
#
# Usage:
#   ./deploy/rootfs/build-rootfs.sh [target_dir]
# Default target_dir: /srv/sandclave/envs/debian-fhs

TARGET_DIR="${1:-/srv/sandclave/envs/debian-fhs}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_TAG="sandclave-debian-fhs:latest"

docker build -f "${SCRIPT_DIR}/Dockerfile.debian-fhs" -t "${IMAGE_TAG}" "${SCRIPT_DIR}"

CID="$(docker create "${IMAGE_TAG}")"
trap 'docker rm -f "${CID}" >/dev/null 2>&1 || true' EXIT

TMP_DIR="${TARGET_DIR}.tmp.$$"
rm -rf "${TMP_DIR}"
mkdir -p "${TMP_DIR}"

docker export "${CID}" | tar -C "${TMP_DIR}" -xf -

if [ -d "${TARGET_DIR}" ]; then
  rm -rf "${TARGET_DIR}.old.$$"
  mv "${TARGET_DIR}" "${TARGET_DIR}.old.$$"
  mv "${TMP_DIR}" "${TARGET_DIR}"
  rm -rf "${TARGET_DIR}.old.$$"
else
  mkdir -p "$(dirname "${TARGET_DIR}")"
  mv "${TMP_DIR}" "${TARGET_DIR}"
fi

echo "Exported slim Debian FHS rootfs to ${TARGET_DIR}"
