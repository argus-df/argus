# Kali Linux, environnement de base

ARGUS DF est conçu pour Kali Linux et s'y exécute avec le Python du système. Les autres Linux et Windows
restent pris en charge.

Le job « Kali Linux (kali-rolling) » de la CI le vérifie à chaque poussée, dans le conteneur officiel
`kalilinux/kali-rolling`, sous un compte ordinaire (`kali`) et non sous root : suite de tests, installation
par pipx, exécutable Linux, exercices, examen et validation NIST.

| Vérification | Résultat |
| --- | --- |
| Suite de tests, Python 3.14.11 de Kali | 607 réussis sur 607, aucun ignoré (essai local, 22 décembre 2026) |
| Installation par pipx, Python 3.14.11 de Kali | Parcours complet sur le disque MBR conforme : 2 partitions, 114 entrées, 364 événements, rapport signé puis vérifié. Interface lancée sans écran (essai local, 22 décembre 2026). |
| Poste Kali 2026.1 avec bureau : GNOME 49.4, Wayland, Python 3.13.12 | Installation par pipx depuis les sources, sans paquet à ajouter. `init`, `login` et `whoami` réussis. La fenêtre de connexion s'ouvre, refuse un mauvais mot de passe et ouvre la fenêtre principale avec le bon ; la connexion figure au journal (saisie simulée par un script, 22 décembre 2026). |
| Exécutable Linux construit sous Ubuntu, lancé sur Kali | Empreinte SHA-256 vérifiée, même parcours conforme (CI, run 51072162109, 22 décembre 2026) |
| Validation NIST CFReDS (10 images) | Aucun écart avec la référence de 94 verdicts (même run, Python 3.12) |

## Installer

### Avec pipx (recommandé)

```
sudo apt install pipx
pipx ensurepath
pipx install argus-df
```

Ouvrez un nouveau terminal, puis lancez `argus-df --version`.

Pour installer la version en cours de développement — le dépôt est en avance sur la 0.1.0 publiée sur
PyPI (voir [distribution.md](distribution.md)) — ou sans passer par PyPI, pipx s'installe depuis le clone :

```
sudo apt install pipx git
git clone https://github.com/argus-df/argus && cd argus
pipx install .
```

`pipx install .` construit le paquet depuis les sources et le pose dans son propre environnement, avec
le Python de Kali : même résultat que `pipx install argus-df`, mais à partir du dépôt (le code le plus
récent) plutôt que de la version publiée sur PyPI.

pipx place ARGUS DF dans son propre environnement et utilise le Python de Kali (3.13 ou 3.14 selon sa version). Les dépendances
natives (pytsk3, libewf-python, PySide6, argon2) sont publiées précompilées : aucun compilateur n'est
nécessaire. Sur une Kali minimale, voir plus bas les bibliothèques de l'interface graphique.

**Icône et menu du bureau.** pipx n'installe ni le fichier `.desktop` ni l'icône : sans eux, GNOME ne
rattache pas la fenêtre à ARGUS DF. Après une installation depuis le clone, copiez-les depuis ce dossier :

```
install -Dm644 packaging/argus-df.desktop ~/.local/share/applications/argus-df.desktop
install -Dm644 packaging/argus-df.svg ~/.local/share/icons/hicolor/scalable/apps/argus-df.svg
```

`~/.local/bin` doit être dans le `PATH` de la session graphique, sinon GNOME ignore l'entrée : après
`pipx ensurepath`, fermez puis rouvrez la session. Pour désinstaller, supprimez aussi ces deux fichiers :
`pipx uninstall` ne les retire pas. Le paquet `.deb` les installe lui-même.

### Archive autonome (sans Python)

Les archives `argus-df-<version>-linux-x64.tar.gz` sont produites par la CI (voir
[distribution.md](distribution.md)).

```
sha256sum -c argus-df-0.2.0.dev0-linux-x64.tar.gz.sha256
tar -xzf argus-df-0.2.0.dev0-linux-x64.tar.gz
./argus-df/argus-df --version
./argus-df/argus-df-gui
```

La ligne de commande n'a besoin d'aucun paquet supplémentaire. L'interface graphique, si.

- **Kali avec bureau.** Les bibliothèques graphiques y sont déjà installées.
- **Kali minimale** (conteneur, serveur, installation sans bureau). Il faut ajouter :

  ```
  sudo apt install libegl1 libgl1 libxkbcommon0 libfontconfig1 libdbus-1-3 libglib2.0-0t64
  ```

  `libglib2.0-0t64` manque à une Kali minimale alors qu'Ubuntu la fournit. Sans elle, Qt ne se
  charge pas. C'est le seul défaut que le premier passage sur Kali a révélé.

Pour l'affichage sous X11, Qt 6 demande en plus `libxcb-cursor0`. Le job « Interface sur affichage
réel (X11 Xvfb, Wayland Weston) » de la CI lance désormais les tests de l'interface à la fois sur un
vrai serveur X virtuel (Xvfb, greffon `xcb`, avec `libxcb-cursor0`) et sous un compositeur Wayland
sans écran (Weston, greffon `wayland` fourni par la roue PySide6, aucun paquet Qt à ajouter) : ces
deux chemins sont donc exercés à chaque poussée (ce job dépend de l'étape « images de référence » ;
celle-ci a été corrigée pour ne plus échouer sur les droits du dossier de sortie). Si l'interface
refuse de démarrer avec « could not load the Qt platform plugin "xcb" », installez `libxcb-cursor0`.

### Depuis les sources

```
sudo apt install git libegl1 libgl1 libxkbcommon0 libfontconfig1 libdbus-1-3 libglib2.0-0t64
git clone https://github.com/argus-df/argus && cd argus
uv sync
uv run argus-df --help
```

Sur Kali, uv utilise le Python du système (3.13 ou 3.14).

## Nom de la commande sur Kali

Utilisez **`argus-df`**. Kali fournit le paquet `argus-server` (version 2:5.0.2-3, analyse de flux
réseau), qui installe `/usr/sbin/argus`.

ARGUS DF n'installe aucune commande `argus`, ni par pip ni dans un futur paquet Debian ou Kali : il
cohabite donc avec `argus-server`.

## Acquérir un support (module 2)

L'acquisition d'une image forensique (voir [phase7.md](phase7.md)) pilote des outils externes qui ne
sont pas des dépendances Python d'ARGUS : installez-les sur Kali.

```
sudo apt install ewf-tools dc3dd hdparm smartmontools
```

- `ewf-tools` fournit `ewfacquire` (conteneur E01) ; `dc3dd` produit une image RAW ; `hdparm` et
  `smartmontools` relèvent l'état d'un disque (modèle, numéro de série, santé SMART).
- ARGUS ouvre la source en lecture seule et journalise le bloqueur déclaré, sans prétendre le garantir.
  Acquérir un **vrai périphérique** (`/dev/sdb`…) suppose un accès **en lecture** au périphérique : voir
  « Accès au périphérique, sans `sudo` » ci-dessous pour l'ouvrir sans root.

Le demandeur **et** l'approbateur doivent être **habilités** pour le domaine « acquisition » (garde-fou
certification, voir [habilitation.md](habilitation.md)) : l'administrateur l'enregistre une fois par personne.

```
# administrateur : habiliter demandeur et approbateur (une fois par personne)
argus-df habilitation grant expert1 acquisition --certificat "ISO 27037 / attest. 2026-14"
argus-df habilitation grant expert2 acquisition --certificat "ISO 27037 / attest. 2026-15"

# enquêteur : ouvrir le périphérique en lecture seule AVANT la demande
#             (ARGUS vérifie la lisibilité de la source dès « acquisition request »)
sudo setfacl -m u:$USER:r /dev/sdb

argus-df acquisition request CASE-2026-001 /dev/sdb --format ewf --scelle S-1 --bloqueur "Tableau T8u"
argus-df case approve 1          # par un second expert L3, habilité lui aussi
argus-df acquisition run 1       # l'image devient une preuve du dossier
sudo setfacl -x u:$USER /dev/sdb # retirer l'accès ensuite
```

**Accès au périphérique, sans `sudo`.** ARGUS range la session et la base par compte système
(`sessions/<utilisateur>.json`). `sudo argus-df …` repart sous root : espace non initialisé, aucune session
ouverte, et `argus-df` posé par pipx dans `~/.local/bin` hors du PATH de root. Gardez donc ARGUS sous le
compte de l'enquêteur et ouvrez-lui le périphérique **en lecture seule** avec `setfacl` (séquence ci-dessus).
ARGUS vérifie la lisibilité de la source **dès `acquisition request`** : posez l'ACL **avant** la demande,
pas seulement avant `run`. Si le support est débranché puis rebranché entre la demande et l'exécution,
l'ACL est perdue — reposez-la avant `run`.

Avec un accès en lecture seule (sans root), `hdparm` et `smartctl` ne peuvent en général plus relever le
modèle, le numéro de série et l'état SMART : ARGUS l'indique alors explicitement au lieu de laisser ces
champs vides. Pour conserver ce relevé, lancez l'acquisition depuis un compte autorisé à interroger le
périphérique. Ce chemin (ACL en lecture seule) n'a pas encore été validé de bout en bout sur un vrai disque.

Le job `acquisition` de la CI installe ces outils et exerce l'acquisition (E01 et RAW) sur une
source-fichier, sans root.

## Ce que Kali 2026.4 propose déjà (relevé du 17 décembre 2026)

Ce relevé a servi à décider de l'empaquetage `.deb`. Conclusion (voir [distribution.md](distribution.md)) :
le paquet embarque sa charge utile plutôt que de s'appuyer sur les paquets Python de la distribution,
`python3-libewf` y étant trop ancien ; `fls`/`icat` de Kali restent utiles pour une contre-expertise.

| Paquet Kali | Version | Pour ARGUS DF |
| --- | --- | --- |
| `python3` | 3.14.10 (3.14.11 le 22 décembre) | Validé : ARGUS DF accepte Python 3.12 à 3.14. |
| `sleuthkit` | 4.15.0 | Même version de TSK que celle de pytsk3. Les outils `fls` et `icat` peuvent servir de contre-expertise sur Kali. |
| `python3-tsk` | 20250801 | Utilisable, à valider. |
| `python3-libewf` | 20140816 | **Trop ancien** : il faudrait mettre ce paquet à jour ou embarquer libewf-python. |
| `python3-pyside6.qtwidgets` | 6.11.2 | Utilisable, à valider. |
| `python3-typer`, `-rich`, `-sqlalchemy`, `-alembic`, `-argon2`, `-cryptography`, `-reportlab`, `-pil` | disponibles | Versions proches de celles du verrou `uv.lock`. Les écarts restent à valider. |

## Limites

- **Architecture.** Seul x86_64 est vérifié. Les dépendances existent pour arm64 (Raspberry Pi,
  Apple Silicon sous virtualisation), mais aucun essai n'a été fait.
- **Bureau réel.** La suite de tests et l'analyse d'une image n'ont tourné que dans le conteneur Kali. Sur
  un poste avec bureau, seules l'installation et la connexion ont été essayées.
- **Interface.** Les tests de l'interface tournent en CI à la fois sur un affichage X11 réel (Xvfb, greffon
  `xcb`) et sous un compositeur Wayland sans écran (Weston, greffon `wayland`). Sur un poste Kali 2026.1 avec
  bureau, elle a aussi été ouverte jusqu'à la connexion sous Wayland natif. Aucun essai au clavier par une
  personne n'est consigné.
- **Nom et icône de la fenêtre.** Depuis `setDesktopFileName("argus-df")`, la fenêtre ne s'annonce plus
  comme `python3` (confirmé sur un poste Kali 2026.1). `StartupWMClass` vaut `argus-df-gui`, la classe
  réelle sous X11. Avec le `.desktop` et l'icône en place, GNOME Shell rattache la fenêtre à ARGUS DF sous X11
  et sous Wayland (essai du 23 décembre 2026 sur Kali 2026.1, GNOME Shell isolé et sans écran). Le paquet
  `.deb` installe ces deux fichiers ; pipx non (voir « Avec pipx »). Les autres bureaux n'ont pas été essayés.
- **Exécutable.** L'archive autonome embarque son propre Python 3.12, pas celui de Kali.
- **Paquet.** Un paquet `.deb` est désormais fourni : fichiers sous `packaging/debian/`, construction par
  `scripts/construire_deb.sh`, documentation dans [distribution.md](distribution.md). Il embarque la charge
  utile autonome sous `/opt/argus-df` (il n'utilise pas le `python3-libewf` trop ancien de Kali) et
  n'installe que `argus-df` et `argus-df-gui`. Construction et vérification sous Linux/Kali, pas sous Windows.
- **Bibliothèques absentes.** Le relevé `ldd` du job liste de nombreuses bibliothèques absentes.
  Presque toutes concernent des modules Qt qu'ARGUS DF ne charge pas (WebEngine, pilotes SQL,
  thème GTK, 3D). Le relevé est publié en artefact `kali-rolling` de chaque run.
