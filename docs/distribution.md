# Distribution : un exécutable par système

**Résultat :** la CI produit à chaque poussée une archive autonome pour Windows et une pour Linux. Elles s'utilisent sans Python ni uv. Chaque archive contient deux exécutables qui partagent les mêmes bibliothèques :

- `argus-df` est la ligne de commande ;
- `argus-df-gui` est l'interface graphique, sans fenêtre de console sous Windows.

Avant d'être publiée, chaque archive joue le parcours complet d'un dossier sur le disque MBR de référence.

En intégration continue, les deux exécutables passent l'essai (« Exécutable conforme », sous Windows et sous Linux : 2 partitions, 114 entrées, 364 événements, rapport signé vérifié). Les 447 tests passent sous les deux systèmes, sans test ignoré. Les archives font 82 Mo (Windows) et 117 Mo (Linux).
Exécution : <https://github.com/argus-df/argus/actions/runs/47658639015> (avant le passage au nom ARGUS DF : exécutables `argus` et `argus-gui`).

## Récupérer une archive

Les archives se trouvent dans les artefacts de l'exécution de la CI :

- `argus-df-0.2.0.dev0-windows-x64` contient `argus-df-0.2.0.dev0-windows-x64.zip` ;
- `argus-df-0.2.0.dev0-linux-x64` contient `argus-df-0.2.0.dev0-linux-x64.tar.gz`.

Chaque archive est accompagnée de son empreinte SHA-256, dans un fichier `.sha256`.

```
# Windows
argus-df\argus-df.exe --version
argus-df\argus-df.exe init --admin admin --nom "Administrateur"
argus-df\argus-df-gui.exe                  # ou : argus-df\argus-df.exe gui

# Linux
tar -xzf argus-df-0.2.0.dev0-linux-x64.tar.gz
./argus-df/argus-df --version
./argus-df/argus-df-gui
```

Le dossier `argus-df/` se déplace en entier : les exécutables cherchent leurs bibliothèques dans `argus-df/_internal/`. L'espace de travail (base, clés, sessions) reste à son emplacement habituel. Les options `--home` et `ARGUS_HOME` restent disponibles, y compris pour `argus-df-gui`.

**Linux :** l'interface a besoin des bibliothèques graphiques du système. Sur Debian ou Ubuntu, il s'agit de `libegl1 libgl1 libxkbcommon0 libfontconfig1 libdbus-1-3`, plus celles de X11 ou de Wayland, déjà présentes sur un poste de bureau. La ligne de commande n'en a pas besoin.

## Construire soi-même

```
uv sync --group dist
uv run pyinstaller packaging/argus.spec --noconfirm
uv run python scripts/smoke_dist.py dist/argus-df tests/data/disks/disk-mbr.E01
```

PyInstaller ne construit que pour le système sur lequel il tourne. L'exécutable Linux se construit donc sous Linux.

La recette est dans `packaging/argus.spec`. Elle ajoute ce que l'analyse automatique des imports ne voit pas :

- les migrations Alembic, lues comme fichiers à l'ouverture de la base ;
- les polices Vera de reportlab, utilisées par le rapport PDF ;
- les modules d'Alembic, que les fichiers de migration importent à l'exécution.

Les exécutables tournent en mode UTF-8, pour que les sorties redirigées restent lisibles sous Windows.

## Ce que l'essai démontre

`scripts/smoke_dist.py` utilise l'exécutable construit, hors de l'environnement Python du projet, sur l'image E01 du disque MBR. Le parcours passe par un enchaînement de comptes :

1. **Administrateur :** initialisation de l'espace, création de trois comptes (L1, L2, L3), création du dossier et affectations.
2. **Opérateur (L1) :** enregistrement de la preuve et vérification de son empreinte.
3. **Technicien (L2) :** analyse, partitions, index, récupération, chronologie à Dakar et export CSV.
4. **Expert (L3) :** établissement du rapport signé.
5. **Opérateur :** vérification du rapport (6 contrôles conformes) et du chaînage du journal.

Enfin, l'essai lance `argus-df-gui` sans écran et vérifie que la fenêtre de connexion tient.

Chaque étape exerce une bibliothèque embarquée : libewf, The Sleuth Kit, Pillow, Argon2, cryptography, Alembic, tzdata, les polices de reportlab et Qt. Si l'une d'elles manquait dans l'archive, la commande correspondante échouerait.

Sous Windows comme sous Linux, l'essai donne :

```
ARGUS 0.2.0.dev0 : 2 partitions, 114 entrées, 364 événements, rapport CASE-2026-901-R001
Exécutable conforme.
```

## Saisie des secrets par l'entrée standard

Pour que la CLI puisse être pilotée par un script, et donc essayée en CI, les mots de passe et la phrase de passe peuvent être lus sur l'entrée standard quand celle-ci est redirigée. Il faut une ligne par saisie, et deux lignes quand une confirmation est demandée. Si les deux lignes diffèrent, ou si l'entrée est vide, la commande s'arrête avec le code 2.

Au terminal, la saisie reste masquée, comme avant. Ce changement corrige aussi un blocage sous Windows : `getpass` y lit la console et ignore l'entrée redirigée. Les tests de `tests/test_cli_stdin.py` le vérifient dans un vrai processus.

## Paquet Debian (.deb)

ARGUS DF se construit aussi en paquet Debian, installable sur Kali ou Debian **sans
dépendre de PyPI ni de GitHub au moment de l'installation**. Les fichiers
d'empaquetage sont sous `packaging/debian/` ; `scripts/construire_deb.sh` enchaîne la
construction.

### Approche retenue, et pourquoi

Le `.deb` installe sous `/opt/argus-df` le **dossier autonome déjà produit par
PyInstaller** (la même charge utile que l'archive Linux : Python, Qt via PySide6,
The Sleuth Kit via pytsk3 et libewf embarqués). Des lanceurs minces sont posés sur le
PATH — `/usr/bin/argus-df` et `/usr/bin/argus-df-gui` — et `packaging/argus-df.desktop`
va dans `/usr/share/applications/`, avec une icône `argus-df` dans le thème hicolor. Le
tout est assemblé avec **debhelper** (`debian/control`, `rules`, `changelog`,
`copyright`, `install`, …).

Le choix s'est fait entre deux options :

- **Paquet source adossé aux paquets Python de la distribution** (`python3-tsk`,
  `python3-pyside6.*`, `python3-libewf`…). Écarté : le relevé de [kali.md](kali.md)
  montre que `python3-libewf` y est en version 20140816, bien trop ancienne pour l'API
  `pyewf` qu'utilise ARGUS DF (≥ 20231119), et que les autres paquets présentent des
  écarts de version encore à valider. Ce chemin obligerait soit à reconstruire un
  `python3-libewf` récent, soit à lier le paquet à l'ABI exacte du Python de Kali (3.13
  ou 3.14 selon la version) : fragile et peu reproductible aujourd'hui.
- **Environnement embarqué** (retenu) : la charge utile autonome ne dépend d'aucun
  paquet Python de la distribution. `libewf-python`/`pyewf` et `pytsk3` sont embarqués à
  partir de leurs **roues précompilées épinglées** (manylinux, aucun compilateur requis) ;
  on n'utilise donc jamais le `python3-libewf` trop ancien de Kali. Les outils `fls` et
  `icat` de `sleuthkit` restent disponibles pour une contre-expertise indépendante, comme
  indiqué dans [kali.md](kali.md).

Avantages : reproductible et vérifiable (mêmes entrées épinglées — `uv.lock` +
`packaging/build-constraints.txt` — donc même charge utile, déjà éprouvée par l'essai de
distribution et la validation NIST), aucune résolution de dépendances Python à
l'installation, aucun couplage à l'ABI du Python du système. Contrepartie : le paquet est
volumineux (≈ 160 Mo décompressés, Qt pour l'essentiel), comme l'archive autonome.

### Dépendances du paquet

Le binaire ne réclame que la glibc. Les bibliothèques graphiques du bureau (`libegl1`,
`libgl1`, `libxkbcommon0`, `libfontconfig1`, `libdbus-1-3`, `libglib2.0-0t64`) ne servent
qu'à l'interface : elles sont en **Recommends** (tirées par un `apt install` normal, mais
pas imposées à un usage en ligne de commande sur une machine sans bureau). `libxcb-cursor0`,
utile au seul chemin X11, est en **Suggests**. Comme pour l'archive autonome, construisez le
paquet sur la distribution cible (idéalement le conteneur `kalilinux/kali-rolling`) pour que
le plancher glibc corresponde à Kali.

### Cohabitation avec argus-server

Le paquet n'installe **aucune** commande `argus` : seulement `argus-df` et `argus-df-gui`. Il
cohabite donc avec le paquet `argus-server` de Debian et de Kali, qui fournit
`/usr/sbin/argus`.

### Construire

```
# Sous Debian ou Kali x86_64 (jamais sous Windows) :
sudo apt-get install -y build-essential dpkg-dev debhelper lintian
scripts/construire_deb.sh                 # construit dist/argus-df puis le .deb
scripts/construire_deb.sh --skip-bundle   # si dist/argus-df existe déjà
```

Le `.deb` est déposé dans `dist/`, et `lintian` est passé si l'outil est présent. Comme
PyInstaller ne cible que le système courant, le paquet Linux se construit sous Linux ;
`dpkg-buildpackage` n'existe pas sous Windows.

### Installer

```
sudo apt install ./argus-df_0.2.0.dev0_amd64.deb
argus-df --version
argus-df-gui
```

`apt install ./fichier.deb` tire les Recommends (bibliothèques du bureau) depuis les dépôts
de Kali. Aucune connexion à PyPI ni à GitHub n'est nécessaire.

### Vérifier (sur Kali ou en CI)

Le paquet ne se construit ni ne s'installe sous Windows : la vérification réelle se fait en
CI Linux ou sur Kali. Après installation :

```
argus-df --version
python3 scripts/smoke_dist.py /opt/argus-df tests/data/disks/disk-mbr.E01
desktop-file-validate /usr/share/applications/argus-df.desktop
```

`smoke_dist.py` rejoue le parcours complet (2 partitions, 114 entrées, 364 événements,
rapport signé vérifié) sur la charge utile installée, ce qui exerce libewf, The Sleuth Kit,
Pillow, Argon2, cryptography, Alembic et Qt.

### Dépôt APT signé : étape de l'utilisateur

Distribuer le `.deb` par un dépôt APT signé (`Release`/`InRelease` signés, clé publiée)
suppose une **clé de signature**. Conformément aux règles de sécurité du projet, la création,
la détention et la rotation de cette clé restent le geste de l'utilisateur : le projet ne crée
ni ne manipule de clé, et aucun secret de ce type n'entre en CI. Un tel dépôt se met en place à
part (par ex. `reprepro` ou `aptly`), avec une clé détenue hors du dépôt de code.

### Limites connues du paquet

- x86_64 uniquement ; charge utile autonome volumineuse (≈ 160 Mo), Qt pour l'essentiel.
- Icône et nom de fenêtre : le paquet installe l'icône `argus-df` et le fichier `.desktop`, dont
  `StartupWMClass` vaut `argus-df-gui`, la classe réelle sous X11. Avec ces deux fichiers, GNOME Shell
  rattache la fenêtre à ARGUS DF (essai du 23 décembre 2026 avec une installation pipx, voir
  [kali.md](kali.md)) ; le paquet lui-même n'a pas encore été essayé sur un poste avec bureau.
- Les surcharges `lintian` d'un paquet « vendor » sous /opt
  (`packaging/debian/argus-df.lintian-overrides`) sont une liste de départ, à réajuster après
  la première construction réelle.

## Limites

- **Signature du code :** les exécutables ne sont pas signés (Authenticode sous Windows). SmartScreen peut avertir au premier lancement.
- **Taille :** environ 160 Mo décompressés. Qt représente l'essentiel, alors que l'interface n'utilise que QtCore, QtGui et QtWidgets.
- **Architecture :** x64 seulement. Les archives ne couvrent ni macOS ni ARM.
- **Linux :** l'archive est construite sur `ubuntu-latest`. Elle fonctionne sur une distribution dont la glibc est au moins aussi récente.

## Nom : ARGUS DF

Le nom public est **ARGUS DF** (Digital Forensics). ARGUS reste l'identité du projet, avec son slogan
« 100 Eyes. One Truth. ». Le nom de distribution et des commandes est `argus-df`, parce que `argus`
est déjà pris : sur PyPI (un outil de calibration 3D) et dans Debian et Kali (paquet `argus`,
analyse de flux réseau, dont `argus-server` installe `/usr/sbin/argus`).

| Élément | Nom |
| --- | --- |
| Paquet (pip et .deb) | `argus-df` |
| Ligne de commande | `argus-df` |
| Interface graphique | `argus-df-gui` |
| Exécutables PyInstaller et artefacts CI | `argus-df`, `argus-df-gui`, `argus-df-<version>-<plateforme>` |
| Ancien nom | les alias `argus` et `argus-gui` sont retirés depuis le 22 décembre 2026, avant toute publication |
| Paquet Debian ou Kali (.deb) | **jamais** de commande `argus` : elle entrerait en conflit avec `argus-server` |

Ce qui **ne change pas**, volontairement :

- **Préfixes signés.** `ARGUS-RAPPORT|v1|…` et `ARGUS-SEAL|v1|…` sont les messages signés des
  rapports et des sceaux du journal. Les changer invaliderait toutes les signatures existantes.
- **Paquet Python.** Le module importé reste `argus`. La colonne `argus_version` de la base et les
  champs `argus` des exports JSON restent aussi.
- **Espace de travail.** Il reste au même emplacement (`%LOCALAPPDATA%\ARGUS`,
  `~/.local/share/argus`) et se choisit toujours avec `ARGUS_HOME` : aucune donnée à migrer.
- **Rapports déjà produits.** Ils citent les commandes `argus …` et restent vérifiables :
  la vérification compare chaque rapport à son propre manifeste signé.

Les exécutables PyInstaller n'ont pas d'alias `argus` : aucune archive n'a été publiée sous
l'ancien nom.
