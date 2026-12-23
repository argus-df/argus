#!/usr/bin/env bash
# Construit le paquet Debian .deb d'ARGUS DF (démonstrateur).
#
# À lancer sous Debian ou Kali x86_64 (jamais sous Windows : dpkg-buildpackage
# n'y existe pas). La construction réelle et sa vérification se font donc en CI
# Linux ou sur une machine Kali.
#
# Étapes :
#   1. construit le dossier autonome dist/argus-df avec PyInstaller (sauf
#      --skip-bundle), à partir des versions verrouillées (uv.lock +
#      packaging/build-constraints.txt) ;
#   2. construit le .deb avec debhelper (packaging/debian/) ;
#   3. (facultatif) passe lintian.
#
# Rien n'est téléchargé au moment de l'INSTALLATION du .deb : la charge utile
# est autonome. Les roues Python ne sont tirées de PyPI qu'à la CONSTRUCTION,
# épinglées par uv.lock et par empreinte (packaging/build-constraints.txt).
#
# Usage : scripts/construire_deb.sh [--skip-bundle] [--bundle DIR] [--no-lintian]
set -euo pipefail

SKIP_BUNDLE=0
NO_LINTIAN=0
BUNDLE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --skip-bundle) SKIP_BUNDLE=1 ;;
    --no-lintian) NO_LINTIAN=1 ;;
    --bundle) shift; BUNDLE="${1:-}" ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Option inconnue : $1" >&2; exit 2 ;;
  esac
  shift
done

# Racine du dépôt.
if ROOT="$(git rev-parse --show-toplevel 2>/dev/null)"; then :; else
  ROOT="$(cd "$(dirname "$0")/.." && pwd)"
fi
cd "$ROOT"

: "${BUNDLE:=dist/argus-df}"

echo "== ARGUS DF : construction du paquet .deb =="
echo "Dépôt  : $ROOT"
echo "Bundle : $BUNDLE"

# --- Prérequis système ---
manquants=""
for outil in dpkg-buildpackage dpkg-parsechangelog dh; do
  command -v "$outil" >/dev/null 2>&1 || manquants="$manquants $outil"
done
if [ -n "$manquants" ]; then
  echo "ERREUR : outils manquants :$manquants" >&2
  echo "Sous Debian/Kali : sudo apt-get install -y build-essential dpkg-dev debhelper lintian" >&2
  exit 1
fi

# --- 1. Dossier autonome (PyInstaller) ---
if [ "$SKIP_BUNDLE" -eq 0 ]; then
  if ! command -v uv >/dev/null 2>&1; then
    echo "ERREUR : uv absent ; installez-le ou relancez avec --skip-bundle." >&2
    exit 1
  fi
  echo "-- PyInstaller : uv sync --group dist, puis pyinstaller packaging/argus.spec"
  uv sync --group dist
  uv run pyinstaller packaging/argus.spec --noconfirm
fi

if [ ! -x "$BUNDLE/argus-df" ] || [ ! -x "$BUNDLE/argus-df-gui" ]; then
  echo "ERREUR : dossier autonome absent ou incomplet dans « $BUNDLE »." >&2
  echo "Attendu : $BUNDLE/argus-df, $BUNDLE/argus-df-gui et $BUNDLE/_internal/." >&2
  echo "Construisez-le (sans --skip-bundle) ou indiquez --bundle DIR." >&2
  exit 1
fi

# --- 2. Construction du .deb avec debhelper ---
# packaging/debian/ est la source de vérité. dpkg-buildpackage exige un dossier
# « debian » à la racine : on l'y met le temps de la construction, puis on
# l'enlève (il n'est jamais versionné, voir .gitignore pour build/ et dist/).
if [ -e debian ] && [ ! -f debian/.argus-transitoire ]; then
  echo "ERREUR : un dossier « debian » existe déjà à la racine ; je n'y touche pas." >&2
  exit 1
fi
nettoyer() { [ -f "$ROOT/debian/.argus-transitoire" ] && rm -rf "$ROOT/debian" || true; }
trap nettoyer EXIT
rm -rf debian
cp -a packaging/debian debian
: > debian/.argus-transitoire
chmod +x debian/rules

# Horodatage reproductible : date du changelog.
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
  if ts="$(dpkg-parsechangelog -l debian/changelog -S Timestamp 2>/dev/null)" && [ -n "$ts" ]; then
    export SOURCE_DATE_EPOCH="$ts"
  fi
fi

echo "-- dpkg-buildpackage -b -us -uc"
export BUNDLE
dpkg-buildpackage -b -us -uc

# Les artefacts sortent dans le dossier parent du dépôt : on les ramène dans dist/.
mkdir -p dist
parent="$(dirname "$ROOT")"
deb=""
for f in "$parent"/argus-df_*.deb; do
  [ -e "$f" ] || continue
  mv -f "$f" dist/
  deb="dist/$(basename "$f")"
done
for f in "$parent"/argus-df_*.changes "$parent"/argus-df_*.buildinfo; do
  [ -e "$f" ] && mv -f "$f" dist/ || true
done

if [ -z "$deb" ]; then
  echo "ERREUR : aucun .deb produit." >&2
  exit 1
fi

echo "== Paquet construit : $ROOT/$deb =="
dpkg-deb --info "$deb" | sed 's/^/   /'
echo "-- Commandes installées (attendu : argus-df et argus-df-gui, jamais « argus ») :"
dpkg-deb --contents "$deb" | grep -E '\./usr/bin/' || true

# --- 3. lintian (facultatif ; n'échoue pas la construction) ---
if [ "$NO_LINTIAN" -eq 0 ] && command -v lintian >/dev/null 2>&1; then
  echo "-- lintian"
  lintian --no-tag-display-limit "$deb" || true
fi

echo "Terminé. Vérification réelle sur Kali/CI : voir docs/distribution.md."
