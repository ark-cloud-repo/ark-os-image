#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCHEMATIC_FILE="${SCHEMATIC_FILE:-${ROOT_DIR}/imager/schematic.yaml}"
OUT_DIR="${OUT_DIR:-${ROOT_DIR}/_out}"
TALOS_VERSION="${TALOS_VERSION:-v1.9.5}"
RELEASE_VERSION="${RELEASE_VERSION:-v0.1.0}"
ARCH="${ARCH:-amd64}"
FACTORY_URL="${FACTORY_URL:-https://factory.talos.dev}"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required command '$1' is not installed" >&2
    exit 1
  fi
}

fetch_schematic_id() {
  require_cmd curl
  require_cmd jq
  local resp id
  resp="$(curl --fail --silent --show-error --retry 5 --retry-delay 5 \
    -X POST \
    -H "Content-Type: application/yaml" \
    --data-binary @"$SCHEMATIC_FILE" \
    "${FACTORY_URL}/schematics")"
  id="$(printf '%s' "$resp" | jq -r '.id // empty')"
  if [[ -z "$id" ]]; then
    echo "error: empty schematic id from ${FACTORY_URL}/schematics: $resp" >&2
    exit 1
  fi
  mkdir -p "$OUT_DIR"
  printf '%s\n' "$id" > "${OUT_DIR}/SCHEMATIC_ID.txt"
  printf '%s' "$id"
}

download_asset() {
  local schematic_id="$1"
  local remote_name="$2"
  local local_path="$3"
  local url="${FACTORY_URL}/image/${schematic_id}/${TALOS_VERSION}/${remote_name}"
  echo "Downloading ${url} -> ${local_path}"
  curl --fail --location --silent --show-error --retry 5 --retry-delay 15 --max-time 600 \
    -o "$local_path" "$url"
}

build_iso() {
  local id="$1"
  download_asset "$id" "metal-${ARCH}.iso" "${OUT_DIR}/ark-${RELEASE_VERSION}-metal-${ARCH}.iso"
}

build_metal_raw() {
  local id="$1"
  download_asset "$id" "metal-${ARCH}.raw.xz" "${OUT_DIR}/ark-${RELEASE_VERSION}-metal-${ARCH}.raw.xz"
}

build_qcow2() {
  local id="$1"
  require_cmd xz
  require_cmd qemu-img
  local xz_file="${OUT_DIR}/ark-${RELEASE_VERSION}-nocloud-${ARCH}.raw.xz"
  local raw_file="${OUT_DIR}/ark-${RELEASE_VERSION}-nocloud-${ARCH}.raw"
  local qcow2_file="${OUT_DIR}/ark-${RELEASE_VERSION}-nocloud-${ARCH}.qcow2"
  download_asset "$id" "nocloud-${ARCH}.raw.xz" "$xz_file"
  xz -dc "$xz_file" > "$raw_file"
  qemu-img convert -f raw -O qcow2 -c "$raw_file" "$qcow2_file"
  rm -f "$raw_file" "$xz_file"
}

write_checksums() {
  (
    cd "$OUT_DIR"
    rm -f SHA256SUMS
    sha256sum ark-* SCHEMATIC_ID.txt > SHA256SUMS
  )
}

usage() {
  echo "Usage: $0 {iso|metal-raw|qcow2|all}" >&2
  exit 2
}

main() {
  local cmd="${1:-}"
  [[ -n "$cmd" ]] || usage
  local schematic_id
  schematic_id="$(fetch_schematic_id)"
  case "$cmd" in
    iso)
      build_iso "$schematic_id"
      ;;
    metal-raw)
      build_metal_raw "$schematic_id"
      ;;
    qcow2)
      build_qcow2 "$schematic_id"
      ;;
    all)
      build_iso "$schematic_id"
      build_metal_raw "$schematic_id"
      build_qcow2 "$schematic_id"
      ;;
    *)
      usage
      ;;
  esac
  write_checksums
}

main "$@"
