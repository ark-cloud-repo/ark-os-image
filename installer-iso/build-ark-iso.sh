#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCHEMATIC_FILE="${SCHEMATIC_FILE:-${ROOT_DIR}/imager/schematic.yaml}"
OUT_DIR="${OUT_DIR:-${ROOT_DIR}/_out}"
RELEASE_VERSION="${RELEASE_VERSION:-v0.4.4}"
TALOS_VERSION="${TALOS_VERSION:-v1.9.5}"
ALPINE_BRANCH="${ALPINE_BRANCH:-v3.21}"
ARCH="${ARCH:-amd64}"
ALPINE_MIRROR="${ALPINE_MIRROR:-https://dl-cdn.alpinelinux.org/alpine}"
FACTORY_URL="${FACTORY_URL:-https://factory.talos.dev}"

SUDO=""
if [[ "$(id -u)" -ne 0 ]]; then
  if command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
  else
    echo "error: root privileges or sudo required to build initramfs" >&2
    exit 1
  fi
fi

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required command '$1' is not installed" >&2
    exit 1
  fi
}

for cmd in go curl jq xz cpio tar awk grub-mkrescue xorriso mtools; do
  require_cmd "$cmd"
done

WORK_DIR="$(mktemp -d)"
cleanup() {
  $SUDO rm -rf "$WORK_DIR"
}
trap cleanup EXIT

ROOTFS="${WORK_DIR}/rootfs"
ISO_DIR="${WORK_DIR}/iso"
mkdir -p "${ROOTFS}" "${ISO_DIR}/boot/grub" "${ISO_DIR}/ark" "${OUT_DIR}"

echo "[1/6] Resolving Talos schematic ID and downloading nocloud-${ARCH}.raw.xz..."
SCHEMATIC_RESP="$(curl --fail --silent --show-error --retry 5 --retry-delay 5 \
  -X POST \
  -H "Content-Type: application/yaml" \
  --data-binary @"$SCHEMATIC_FILE" \
  "${FACTORY_URL}/schematics")"
SCHEMATIC_ID="$(printf '%s' "$SCHEMATIC_RESP" | jq -r '.id // empty')"
if [[ -z "$SCHEMATIC_ID" ]]; then
  echo "error: empty schematic id from ${FACTORY_URL}/schematics: $SCHEMATIC_RESP" >&2
  exit 1
fi
printf '%s\n' "$SCHEMATIC_ID" > "${OUT_DIR}/SCHEMATIC_ID.txt"

TALOS_IMAGE_URL="${FACTORY_URL}/image/${SCHEMATIC_ID}/${TALOS_VERSION}/nocloud-${ARCH}.raw.xz"
curl --fail --location --silent --show-error --retry 5 --retry-delay 15 --max-time 600 \
  -o "${ISO_DIR}/ark/nocloud-${ARCH}.raw.xz" "$TALOS_IMAGE_URL"

echo "[2/6] Resolving Alpine ${ALPINE_BRANCH} release metadata..."
LATEST_YAML="$(curl --fail --silent --show-error --retry 5 \
  "${ALPINE_MIRROR}/${ALPINE_BRANCH}/releases/x86_64/latest-releases.yaml")"

ALPINE_MINIROOTFS_TAR="$(printf '%s\n' "$LATEST_YAML" | awk '
  /^[[:space:]]*-($|[[:space:]])/ { flavor=""; file="" }
  /^[[:space:]]*flavor:/ { flavor=$2 }
  /^[[:space:]]*file:/ { file=$2 }
  flavor == "alpine-minirootfs" && file != "" { print file; exit }
')"

if [[ -z "$ALPINE_MINIROOTFS_TAR" ]]; then
  echo "error: failed to resolve alpine-minirootfs from latest-releases.yaml" >&2
  exit 1
fi
echo "Resolved Alpine minirootfs: ${ALPINE_MINIROOTFS_TAR}"

echo "[3/6] Bootstrapping Alpine rootfs with linux-virt, gptfdisk, dosfstools, xz..."
curl --fail --location --silent --show-error --retry 5 \
  -o "${WORK_DIR}/${ALPINE_MINIROOTFS_TAR}" \
  "${ALPINE_MIRROR}/${ALPINE_BRANCH}/releases/x86_64/${ALPINE_MINIROOTFS_TAR}"
$SUDO tar -xzf "${WORK_DIR}/${ALPINE_MINIROOTFS_TAR}" -C "${ROOTFS}"

curl --fail --location --silent --show-error --retry 5 \
  -o "${WORK_DIR}/APKINDEX.tar.gz" \
  "${ALPINE_MIRROR}/${ALPINE_BRANCH}/main/x86_64/APKINDEX.tar.gz"
tar -xzf "${WORK_DIR}/APKINDEX.tar.gz" -C "${WORK_DIR}" APKINDEX
APK_STATIC_VER="$(awk '
  /^P:apk-tools-static$/ { found=1; next }
  found && /^V:/ { print substr($0, 3); exit }
  /^$/ { found=0 }
' "${WORK_DIR}/APKINDEX")"
if [[ -z "$APK_STATIC_VER" ]]; then
  echo "error: could not resolve apk-tools-static version from APKINDEX" >&2
  exit 1
fi

curl --fail --location --silent --show-error --retry 5 \
  -o "${WORK_DIR}/apk-tools-static.apk" \
  "${ALPINE_MIRROR}/${ALPINE_BRANCH}/main/x86_64/apk-tools-static-${APK_STATIC_VER}.apk"
tar -xzf "${WORK_DIR}/apk-tools-static.apk" -C "${WORK_DIR}" sbin/apk.static
chmod +x "${WORK_DIR}/sbin/apk.static"

$SUDO "${WORK_DIR}/sbin/apk.static" \
  -X "${ALPINE_MIRROR}/${ALPINE_BRANCH}/main" \
  -X "${ALPINE_MIRROR}/${ALPINE_BRANCH}/community" \
  -U --allow-untrusted --root "${ROOTFS}" --initdb add \
  alpine-base linux-virt kmod sgdisk dosfstools xz util-linux util-linux-misc parted e2fsprogs

for mod_dir in "${ROOTFS}/lib/modules/"*; do
  if [[ -d "$mod_dir" ]]; then
    kver="$(basename "$mod_dir")"
    $SUDO chroot "${ROOTFS}" /sbin/depmod -a "$kver"
    test -s "${mod_dir}/modules.dep" || { echo "error: empty modules.dep for $kver" >&2; exit 1; }
  fi
done

$SUDO cp "${ROOTFS}/boot/vmlinuz-virt" "${ISO_DIR}/boot/vmlinuz-virt"
$SUDO rm -rf "${ROOTFS}/boot/"* "${ROOTFS}/var/cache/apk/"* "${ROOTFS}/usr/share/doc" "${ROOTFS}/usr/share/man"

echo "[4/6] Building static ark-installer and bundling talosctl ${TALOS_VERSION}..."
$SUDO mkdir -p "${ROOTFS}/usr/local/bin"
(
  cd "${ROOT_DIR}"
  CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" go build -trimpath -ldflags="-s -w -X github.com/ark-cloud-os/ark-os-image/pkg/installer.InstallerVersion=${RELEASE_VERSION}" \
    -o "${WORK_DIR}/ark-installer" ./cmd/ark-installer
)
$SUDO cp "${WORK_DIR}/ark-installer" "${ROOTFS}/usr/local/bin/ark-installer"
$SUDO chmod 0755 "${ROOTFS}/usr/local/bin/ark-installer"

curl --fail --location --silent --show-error --retry 5 --retry-delay 10 \
  -o "${WORK_DIR}/talosctl" \
  "https://github.com/siderolabs/talos/releases/download/${TALOS_VERSION}/talosctl-linux-${ARCH}"
$SUDO cp "${WORK_DIR}/talosctl" "${ROOTFS}/usr/local/bin/talosctl"
$SUDO chmod 0755 "${ROOTFS}/usr/local/bin/talosctl"

for req_bin in modprobe depmod sgdisk mkfs.vfat xz partx partprobe blockdev mount umount sync stty ark-installer talosctl; do
  $SUDO chroot "${ROOTFS}" /bin/sh -c "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin command -v $req_bin >/dev/null 2>&1" \
    || { echo "error: required live binary missing in rootfs: $req_bin" >&2; exit 1; }
done

$SUDO cp "${ROOT_DIR}/installer-iso/init.sh" "${ROOTFS}/init"
$SUDO chmod 0755 "${ROOTFS}/init"

echo "[5/6] Packing initramfs..."
$SUDO sh -c "cd '${ROOTFS}' && find . -print0 | cpio --null -o --format=newc 2>/dev/null | xz --check=crc32 -T0 -6 > '${ISO_DIR}/boot/initramfs-ark'"

cat > "${ISO_DIR}/boot/grub/grub.cfg" <<EOF
serial --unit=0 --speed=115200
terminal_input console serial
terminal_output console serial
set timeout=3
set default=0

menuentry "Ark Cloud OS ${RELEASE_VERSION} Live Installer" {
    linux /boot/vmlinuz-virt console=tty0 console=ttyS0,115200n8 quiet
    initrd /boot/initramfs-ark
}

menuentry "Ark Cloud OS ${RELEASE_VERSION} Live Installer (Verbose)" {
    linux /boot/vmlinuz-virt console=tty0 console=ttyS0,115200n8
    initrd /boot/initramfs-ark
}
EOF

echo "[6/6] Generating hybrid BIOS/UEFI ISO..."
ISO_OUT="${OUT_DIR}/ark-${RELEASE_VERSION}-installer-${ARCH}.iso"
grub-mkrescue -o "$ISO_OUT" "${ISO_DIR}" -- -volid ARK_INSTALL

(
  cd "${OUT_DIR}"
  rm -f SHA256SUMS
  sha256sum ark-* SCHEMATIC_ID.txt > SHA256SUMS
)

ls -lh "$ISO_OUT"
