#!/usr/bin/env bash
# Produit les images E01 de référence à partir de l'image FAT16 générée,
# avec l'outil de référence ewfacquire (paquet Debian ewf-tools).
# À lancer sous Linux, depuis la racine du dépôt :
#   docker run --rm -v "$PWD:/work" -w /work python:3.12-slim bash scripts/make_ewf_images.sh
set -euo pipefail

apt-get update -qq >/dev/null
apt-get install -y -qq ewf-tools >/dev/null
ewfacquire -V | head -1

python3 scripts/make_fat16_image.py /tmp/src
mkdir -p tests/data/ewf
rm -f tests/data/ewf/*

for compression in best none; do
  ewfacquire -u -q \
    -t "tests/data/ewf/fat16-${compression}" \
    -c "${compression}" \
    -f encase6 \
    -d sha1 \
    -C "CASE-2026-000" -D "Image FAT16 de test ARGUS" -E "E-01" -e "ARGUS" -N "Phase 0" \
    -m fixed -M physical \
    /tmp/src/fat16.raw
done

cp /tmp/src/fat16.truth.json tests/data/ewf/fat16.truth.json
ewfverify -q tests/data/ewf/fat16-best.E01
ls -l tests/data/ewf
