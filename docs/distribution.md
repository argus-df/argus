# Distribution : un exécutable par système

**Résultat :** la CI produit à chaque poussée une archive autonome pour Windows et une pour Linux. Elles s'utilisent sans Python ni uv. Chaque archive contient deux exécutables qui partagent les mêmes bibliothèques :

- `argus-df` est la ligne de commande ;
- `argus-df-gui` est l'interface graphique, sans fenêtre de console sous Windows.

Avant d'être publiée, chaque archive joue le parcours complet d'un dossier sur le disque MBR de référence.

En intégration continue, les deux exécutables passent l'essai (« Exécutable conforme », sous Windows et sous Linux : 2 partitions, 114 entrées, 364 événements, rapport signé vérifié). Les 447 tests passent sous les deux systèmes, sans test ignoré. Les archives font 82 Mo (Windows) et 117 Mo (Linux).
Exécution : <https://github.com/zedexfasho/argus/actions/runs/47658639015> (avant le passage au nom ARGUS DF : exécutables `argus` et `argus-gui`).

## Récupérer une archive

Les archives se trouvent dans les artefacts de l'exécution de la CI :

- `argus-df-0.1.0-windows-x64` contient `argus-df-0.1.0-windows-x64.zip` ;
- `argus-df-0.1.0-linux-x64` contient `argus-df-0.1.0-linux-x64.tar.gz`.

Chaque archive est accompagnée de son empreinte SHA-256, dans un fichier `.sha256`.

```
# Windows
argus-df\argus-df.exe --version
argus-df\argus-df.exe init --admin admin --nom "Administrateur"
argus-df\argus-df-gui.exe                  # ou : argus-df\argus-df.exe gui

# Linux
tar -xzf argus-df-0.1.0-linux-x64.tar.gz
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
ARGUS 0.1.0 : 2 partitions, 114 entrées, 364 événements, rapport CASE-2026-901-R001
Exécutable conforme.
```

## Saisie des secrets par l'entrée standard

Pour que la CLI puisse être pilotée par un script, et donc essayée en CI, les mots de passe et la phrase de passe peuvent être lus sur l'entrée standard quand celle-ci est redirigée. Il faut une ligne par saisie, et deux lignes quand une confirmation est demandée. Si les deux lignes diffèrent, ou si l'entrée est vide, la commande s'arrête avec le code 2.

Au terminal, la saisie reste masquée, comme avant. Ce changement corrige aussi un blocage sous Windows : `getpass` y lit la console et ignore l'entrée redirigée. Les tests de `tests/test_cli_stdin.py` le vérifient dans un vrai processus.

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
| Paquet (pip, futur .deb) | `argus-df` |
| Ligne de commande | `argus-df` |
| Interface graphique | `argus-df-gui` |
| Exécutables PyInstaller et artefacts CI | `argus-df`, `argus-df-gui`, `argus-df-<version>-<plateforme>` |
| Ancien nom | les alias `argus` et `argus-gui` sont retirés depuis le 22 décembre 2026, avant toute publication |
| Futur paquet Debian ou Kali | **jamais** de commande `argus` : elle entrerait en conflit avec `argus-server` |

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
