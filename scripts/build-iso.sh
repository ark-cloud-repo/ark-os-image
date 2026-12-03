#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE_FILE="${PROFILE_FILE:-${ROOT_DIR}/imager/talos-profile.yaml}"
OUT_DIR="${OUT_DIR:-${ROOT_DIR}/_out}"
TALOS_VERSION="${TALOS_VERSION:-v1.9.5}"
IMAGER_IMAGE="${IMAGER_IMAGE:-ghcr.io/siderolabs/imager:${TALOS_VERSION}}"
ARCH="${ARCH:-amd64}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1740000000}"

KERNEL_ARGS=(
  "intel_iommu=on"
  "amd_iommu=on"
  "iommu=pt"
  "hugepagesz=1G"
  "module_blacklist=nouveau"
)

SYSTEM_EXTENSIONS=(
  "siderolabs/iscsi-tools"
  "siderolabs/qemu-guest-agent"
  "siderolabs/util-linux-tools"
  "siderolabs/intel-ucode"
  "siderolabs/amd-ucode"
)

extract_profile_doc() {
  local target_index="$1"
  awk -v idx="$target_index" '
    BEGIN { doc = 0 }
    /^---$/ { doc++; next }
    doc == idx { print }
  ' "$PROFILE_FILE"
}

run_imager() {
  local target="$1"
  local doc_index="$2"
  local artifact_dir="${OUT_DIR}/${target}"

  mkdir -p "$artifact_dir"

  if ! command -v docker >/dev/null 2>&1; then
    echo "error: docker is required to run ${IMAGER_IMAGE}" >&2
    exit 1
  fi

  local profile_tmp
  profile_tmp="$(mktemp)"
  trap 'rm -f "$profile_tmp"' RETURN
  extract_profile_doc "$doc_index" > "$profile_tmp"

  local imager_flags=(
    "--arch" "$ARCH"
    "--base-installer-image" "ghcr.io/siderolabs/installer:${TALOS_VERSION}"
  )
  for arg in "${KERNEL_ARGS[@]}"; do
    imager_flags+=("--extra-kernel-arg" "$arg")
  done
  for ext in "${SYSTEM_EXTENSIONS[@]}"; do
    imager_flags+=("--system-extension-image" "ghcr.io/${ext}:${TALOS_VERSION}")
  done

  docker run --rm -i \
    --platform "linux/${ARCH}" \
    -e "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}" \
    -v "${artifact_dir}:/out" \
    "${IMAGER_IMAGE}" \
    "${target}" "${imager_flags[@]}" < "$profile_tmp"

  (
    cd "$artifact_dir"
    sha256sum * > SHA256SUMS
  )
}

usage() {
  echo "Usage: $0 {iso|metal-raw|qcow2|all}" >&2
  exit 2
}

main() {
  local cmd="${1:-}"
  case "$cmd" in
    iso)
      run_imager "iso" 1
      ;;
    metal-raw)
      run_imager "metal" 2
      ;;
    qcow2)
      run_imager "nocloud" 3
      ;;
    all)
      run_imager "iso" 1
      run_imager "metal" 2
      run_imager "nocloud" 3
      ;;
    *)
      usage
      ;;
  esac
}

main "$@"
