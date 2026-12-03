#!/bin/sh
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

mkdir -p /proc /sys /dev /tmp /run /mnt/iso
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts
mount -t devpts devpts /dev/pts 2>/dev/null || true
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /run

for mod in \
  virtio_pci virtio_blk virtio_net virtio_scsi \
  ahci libahci sd_mod nvme nvme_core \
  e1000 e1000e igb ixgbe \
  vfat fat nls_cp437 nls_iso8859_1 ext4 \
  sr_mod cdrom isofs overlay squashfs loop
do
  modprobe "$mod" 2>/dev/null || true
done

mdev -s 2>/dev/null || true
sleep 1
mdev -s 2>/dev/null || true

ip link set lo up 2>/dev/null || ifconfig lo up 2>/dev/null || true

for iface_path in /sys/class/net/*; do
  [ -e "$iface_path" ] || continue
  iface="$(basename "$iface_path")"
  [ "$iface" = "lo" ] && continue
  ip link set "$iface" up 2>/dev/null || ifconfig "$iface" up 2>/dev/null || true
  if command -v udhcpc >/dev/null 2>&1; then
    udhcpc -i "$iface" -n -q -t 3 -T 2 >/dev/null 2>&1 || true
  fi
done

mount_iso() {
  if command -v blkid >/dev/null 2>&1; then
    iso_dev="$(blkid -L ARK_INSTALL 2>/dev/null || true)"
    if [ -n "$iso_dev" ] && mount -r -t iso9660 "$iso_dev" /mnt/iso 2>/dev/null; then
      if [ -f /mnt/iso/ark/nocloud-amd64.raw.xz ]; then
        return 0
      fi
      umount /mnt/iso 2>/dev/null || true
    fi
  fi

  for dev in /dev/sr* /dev/sd* /dev/vd* /dev/nvme*; do
    [ -b "$dev" ] || continue
    if mount -r -t iso9660 "$dev" /mnt/iso 2>/dev/null; then
      if [ -f /mnt/iso/ark/nocloud-amd64.raw.xz ]; then
        return 0
      fi
      umount /mnt/iso 2>/dev/null || true
    fi
  done
  return 1
}

attempt=0
while [ "$attempt" -lt 5 ]; do
  if mount_iso; then
    break
  fi
  attempt=$((attempt + 1))
  sleep 1
  mdev -s 2>/dev/null || true
done

printf '\033[2J\033[H'
printf '\033[1;36m============================================================\033[0m\n'
printf '\033[1;36m   Ark Cloud OS v0.2.1 Live Installer (Talos v1.9.5)        \033[0m\n'
printf '\033[1;36m============================================================\033[0m\n'

if [ ! -f /mnt/iso/ark/nocloud-amd64.raw.xz ]; then
  echo "WARNING: /mnt/iso/ark/nocloud-amd64.raw.xz not found; dropping to shell."
  while true; do
    if command -v cttyhack >/dev/null 2>&1; then
      setsid cttyhack /bin/sh
    else
      /bin/sh
    fi
  done
fi

if command -v cttyhack >/dev/null 2>&1; then
  setsid cttyhack /usr/local/bin/ark-installer --image-path /mnt/iso/ark/nocloud-amd64.raw.xz
else
  /usr/local/bin/ark-installer --image-path /mnt/iso/ark/nocloud-amd64.raw.xz
fi

echo "ark-installer exited; launching recovery shell."
while true; do
  if command -v cttyhack >/dev/null 2>&1; then
    setsid cttyhack /bin/sh
  else
    /bin/sh
  fi
done
