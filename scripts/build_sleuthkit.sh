#!/usr/bin/env bash
# Compile les outils de The Sleuth Kit (mmls, fls, icat, fsstat) dans une version
# donnée, pour que la référence soit la même version de TSK que celle embarquée
# par pytsk3 : la comparaison porte alors sur ARGUS, pas sur l'écart entre versions.
# Usage : bash scripts/build_sleuthkit.sh <version> <préfixe>   (ex. 4.15.0 /opt/tsk)
set -euo pipefail
VERSION="$1"
PREFIX="$2"
if [ -x "$PREFIX/bin/fls" ] && "$PREFIX/bin/fls" -V | grep -q "$VERSION"; then
  "$PREFIX/bin/fls" -V
  exit 0
fi
sudo apt-get install -y -qq build-essential zlib1g-dev >/dev/null
WORK=$(mktemp -d)
curl -fsSL -o "$WORK/tsk.tar.gz" \
  "https://github.com/sleuthkit/sleuthkit/releases/download/sleuthkit-${VERSION}/sleuthkit-${VERSION}.tar.gz"
tar -xzf "$WORK/tsk.tar.gz" -C "$WORK"
cd "$WORK/sleuthkit-${VERSION}"
./configure --prefix="$PREFIX" --disable-java --disable-cppunit \
  --without-afflib --without-libewf --without-libvhdi --without-libvmdk --without-libvslvm >/dev/null
make -j"$(nproc)" >/dev/null
make install >/dev/null
"$PREFIX/bin/fls" -V
