#!/usr/bin/env bash
# Extra variants: multi-segment uncompressed E01 and a populated exFAT through FUSE.
set -euo pipefail
OUT=${1:?pasta}
cd "$OUT"
MNT=$(mktemp -d)
if command -v mount.exfat-fuse >/dev/null; then
  truncate -s 48M exfat.img
  mkfs.exfat -L EXTERNO exfat.img >/dev/null
  LOOP=$(losetup -f --show exfat.img)
  mount.exfat-fuse "$LOOP" "$MNT"
  mkdir -p "$MNT/logs/antigos"
  seq 1 30000 > "$MNT/logs/app.log"
  echo "vai ser apagado" > "$MNT/logs/antigos/velho.log"
  seq 1 20000 > "$MNT/logs/antigos/grande-apagado.log"
  echo "fica" > "$MNT/leia-me.txt"
  sync
  rm -f "$MNT/logs/antigos/velho.log" "$MNT/logs/antigos/grande-apagado.log"
  sync
  umount "$MNT"
  losetup -d "$LOOP"
  dd if=exfat.img of=disk.raw bs=512 seek=460800 conv=notrunc status=none
fi
rmdir "$MNT"
ls -la split.E* exfat.img
