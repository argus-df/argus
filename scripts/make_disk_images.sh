#!/usr/bin/env bash
# Disques de référence de la phase 2 et sorties de The Sleuth Kit.
#
#   disk-mbr.raw : table MBR, p1 FAT32, p2 NTFS
#   disk-gpt.raw : table GPT, p1 ext4,  p2 exFAT
#   disk-mbr.E01 : le disque MBR en E01 (ewfacquire)
#
# Chaque système de fichiers reçoit le même corpus (scripts/make_corpus.py),
# puis deux fichiers y sont supprimés. Pour chaque disque, le script enregistre
# les sorties de mmls, fls -r -p, fls -r -m et l'empreinte de icat pour chaque
# fichier : c'est la référence à laquelle ARGUS est comparé.
#
# Linux uniquement, à lancer en root (montages en boucle).
# Usage : sudo TSK_PREFIX=/opt/tsk bash scripts/make_disk_images.sh <corpus> <sortie>
set -euo pipefail

CORPUS=$(realpath "$1")
OUT=$(realpath -m "$2")
MANIFEST="$(dirname "$CORPUS")/corpus.json"
MNT=$(mktemp -d)
mkdir -p "$OUT"

# Outils TSK de référence : ceux de TSK_PREFIX (même version que celle embarquée par
# pytsk3, voir scripts/build_sleuthkit.sh), sinon ceux de la distribution.
if [ -n "${TSK_PREFIX:-}" ]; then
  export PATH="$TSK_PREFIX/bin:$PATH"
  export LD_LIBRARY_PATH="$TSK_PREFIX/lib:${LD_LIBRARY_PATH:-}"
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ntfs-3g exfatprogs exfat-fuse dosfstools e2fsprogs gdisk fdisk ewf-tools attr >/dev/null

command -v mmls >/dev/null || apt-get install -y -qq sleuthkit >/dev/null

populate() {  # $1 = point de montage, $2 = 1 pour ajouter le flux alternatif NTFS
  cp -r --preserve=timestamps "$CORPUS"/. "$1"/
  if [ "${2:-0}" = 1 ]; then
    python3 - "$1" "$MANIFEST" <<'EOF'
import json, os, sys
root, manifest = sys.argv[1], json.load(open(sys.argv[2], encoding="utf-8"))
for rel, ads in manifest["ads"].items():
    os.setxattr(os.path.join(root, rel), "user." + ads["stream"], ads["content"].encode())
EOF
  fi
  python3 - "$1" "$MANIFEST" <<'EOF'
import json, os, sys
root, manifest = sys.argv[1], json.load(open(sys.argv[2], encoding="utf-8"))
for rel, info in manifest["files"].items():
    if info["supprime"]:
        os.remove(os.path.join(root, rel))
EOF
  sync
}

part_loop() {  # $1 = image, $2 = numéro de partition -> périphérique en boucle
  local start sectors
  read -r start sectors < <(partx -g -n "$2" -o START,SECTORS "$1")
  losetup --show -f -o $((start * 512)) --sizelimit $((sectors * 512)) "$1"
}

build_disk() {  # $1 = nom, $2 = mbr|gpt
  local img="$OUT/$1.raw"
  rm -f "$img"
  truncate -s 160M "$img"
  if [ "$2" = mbr ]; then
    printf 'label: dos\nlabel-id: 0x41524755\nstart=2048, size=131072, type=c\nstart=133120, type=7\n' | sfdisk -q "$img"
  else
    sfdisk -q "$img" <<'TABLE'
label: gpt
label-id: 41524755-5300-4000-8000-000000000001
start=2048, size=131072, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="ARGUS-EXT4", uuid=41524755-5300-4000-8000-000000000002
start=133120, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name="ARGUS-EXFAT", uuid=41524755-5300-4000-8000-000000000003
TABLE
  fi
  local p1 p2 start2
  p1=$(part_loop "$img" 1)
  p2=$(part_loop "$img" 2)
  start2=$(partx -g -n 2 -o START "$img" | tr -d ' ')
  if [ "$2" = mbr ]; then
    mkfs.vfat -F 32 -n ARGUSFAT32 -i 41524755 -h 2048 "$p1" >/dev/null
    mount -o utf8 "$p1" "$MNT" && populate "$MNT" && umount "$MNT"
    mkntfs -Q -q -L ARGUS-NTFS -p "$start2" -H 255 -S 63 "$p2"
    ntfs-3g -o streams_interface=xattr "$p2" "$MNT" && populate "$MNT" 1 && umount "$MNT"
  else
    mkfs.ext4 -q -L ARGUS-EXT4 -U 41524755-5300-4000-8000-0000000000e4 "$p1"
    mount "$p1" "$MNT" && populate "$MNT" && umount "$MNT"
    mkfs.exfat -L ARGUSEXFAT "$p2" >/dev/null
    (mount -t exfat "$p2" "$MNT" || mount.exfat-fuse "$p2" "$MNT") && populate "$MNT" && umount "$MNT"
  fi
  losetup -d "$p1" "$p2"
}

references() {  # $1 = chemin de l'image
  local img="$1" base="${1%.*}"
  mmls "$img" > "$base.mmls.txt"
  # Partitions allouées : lignes dont la colonne Slot n'est ni « Meta » ni « ------- »
  awk '$1 ~ /^[0-9]+:$/ && $2 != "Meta" && $2 !~ /^-+$/ {print $3+0}' "$base.mmls.txt" | while read -r start; do
    fls -r -p -o "$start" "$img" > "$base.p$start.fls.txt"
    fls -r -m / -o "$start" "$img" > "$base.p$start.body.txt"
    fsstat -o "$start" "$img" | grep -m1 'File System Type:' > "$base.p$start.fstype.txt"
    # icat de chaque fichier régulier alloué (flux NTFS compris)
    python3 - "$img" "$start" "$base.p$start.fls.txt" "$base.p$start.icat.json" <<'EOF'
import hashlib, json, re, subprocess, sys
img, start, fls_path, out = sys.argv[1:]
result = {}
for line in open(fls_path, encoding="utf-8", errors="surrogateescape"):
    m = re.match(r"^r/r (\S+):\t(.*)$", line.rstrip("\n"))
    if not m:
        continue
    inode, path = m.groups()
    data = subprocess.run(["icat", "-o", start, img, inode], capture_output=True, check=True).stdout
    result[f"{inode}\t{path}"] = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
json.dump(result, open(out, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
EOF
  done
  sha256sum "$img" | cut -d' ' -f1 > "$base.sha256"
}

build_disk disk-mbr mbr
build_disk disk-gpt gpt
for img in "$OUT"/disk-mbr.raw "$OUT"/disk-gpt.raw; do references "$img"; done

ewfacquire -u -q -t "$OUT/disk-mbr" -c best -f encase6 -d sha1 -C ARGUS -D "Disque MBR de test" \
  -e ARGUS -E E-01 -N "Genere par make_disk_images.sh" -m fixed -M physical "$OUT/disk-mbr.raw" >/dev/null
cp "$MANIFEST" "$OUT/corpus.json"
mmls -V | head -1 > "$OUT/tsk-version.txt"
chmod -R a+rX "$OUT"
ls -l "$OUT"
