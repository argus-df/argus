# Kali Linux

**Résultat :** ARGUS DF fonctionne sur Kali Linux 2026.4 (kali-rolling). C'est vérifié à chaque poussée
par le job « Kali Linux (kali-rolling) » de la CI, dans le conteneur officiel
`kalilinux/kali-rolling`. Tout s'exécute sous un compte ordinaire, `kali`, et non sous root.

| Vérification | Résultat (run GitHub Actions 50051156851, 17 décembre 2026) |
| --- | --- |
| Suite de tests (Python 3.12.16 installé par uv) | 456 réussis sur 456, aucun ignoré |
| Exécutable Linux construit sous Ubuntu, lancé sur Kali | Empreinte SHA-256 vérifiée. Parcours complet sur le disque MBR conforme : 2 partitions, 114 entrées, 364 événements, rapport signé puis vérifié. Interface lancée sans écran. |
| Validation NIST CFReDS (10 images) | Les 94 verdicts sont identiques à la référence : 0 faux intact, 10 images inchangées |

## Installer

### Archive autonome (sans Python)

Les archives `argus-df-<version>-linux-x64.tar.gz` sont produites par la CI (voir
[distribution.md](distribution.md)).

```
sha256sum -c argus-df-0.1.0-linux-x64.tar.gz.sha256
tar -xzf argus-df-0.1.0-linux-x64.tar.gz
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

Pour l'affichage sous X11, Qt 6 demande en plus `libxcb-cursor0`. **Ce point n'est pas vérifié en
CI** : l'interface n'y est essayée que sans écran (`QT_QPA_PLATFORM=offscreen`). Si l'interface
refuse de démarrer avec « could not load the Qt platform plugin "xcb" », installez
`libxcb-cursor0`.

### Depuis les sources

```
sudo apt install git libegl1 libgl1 libxkbcommon0 libfontconfig1 libdbus-1-3 libglib2.0-0t64
git clone <dépôt> && cd argus
uv sync
uv run argus-df --help
```

uv installe lui-même Python 3.12, la version qu'exige ARGUS DF. Il ne touche pas au Python 3.14 de
Kali. Les dépendances natives (pytsk3, libewf-python, PySide6, argon2) sont publiées précompilées
pour x86_64 comme pour arm64 : aucun compilateur n'est nécessaire.

## Nom de la commande sur Kali

Utilisez **`argus-df`**. Kali fournit le paquet `argus-server` (version 2:5.0.2-3, analyse de flux
réseau), qui installe `/usr/sbin/argus`.

Une installation par pip crée aussi l'alias `argus`, conservé pour la transition. Si `argus-server`
est installé, c'est l'ordre du `PATH` qui décide quel `argus` est lancé. Un futur paquet Debian ou
Kali ne fournira jamais de commande `argus`.

## Ce que Kali 2026.4 propose déjà (relevé du 17 décembre 2026)

Ce relevé prépare un éventuel paquet `.deb` qui s'appuierait sur les paquets de la distribution.

| Paquet Kali | Version | Pour ARGUS DF |
| --- | --- | --- |
| `python3` | 3.14.10 | ARGUS DF exige aujourd'hui 3.12 (`>=3.12,<3.13`). Un `.deb` imposera de valider 3.14. |
| `sleuthkit` | 4.15.0 | Même version de TSK que celle de pytsk3. Les outils `fls` et `icat` peuvent servir de contre-expertise sur Kali. |
| `python3-tsk` | 20250801 | Utilisable, à valider. |
| `python3-libewf` | 20140816 | **Trop ancien** : il faudrait mettre ce paquet à jour ou embarquer libewf-python. |
| `python3-pyside6.qtwidgets` | 6.11.2 | Utilisable, à valider. |
| `python3-typer`, `-rich`, `-sqlalchemy`, `-alembic`, `-argon2`, `-cryptography`, `-reportlab`, `-pil` | disponibles | Versions proches de celles du verrou `uv.lock`. Les écarts restent à valider. |

## Limites

- **Architecture.** Seul x86_64 est vérifié. Les dépendances existent pour arm64 (Raspberry Pi,
  Apple Silicon sous virtualisation), mais aucun essai n'a été fait.
- **Conteneur.** Les essais tournent dans le conteneur Kali, pas sur une installation complète avec
  bureau (métapaquet `kali-linux-default`).
- **Interface.** Elle est essayée sans écran, jamais sur un affichage X11 ou Wayland réel.
- **Python.** Les essais utilisent le Python 3.12 apporté par uv, pas le Python 3.14 du système.
- **Paquet.** Il n'existe pas encore de paquet `.deb`.
- **Bibliothèques absentes.** Le relevé `ldd` du job liste de nombreuses bibliothèques absentes.
  Presque toutes concernent des modules Qt qu'ARGUS DF ne charge pas (WebEngine, pilotes SQL,
  thème GTK, 3D). Le relevé est publié en artefact `kali-rolling` de chaque run.
