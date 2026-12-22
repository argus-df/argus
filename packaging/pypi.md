# ARGUS DF

**100 Eyes. One Truth.**

ARGUS DF (Digital Forensics) est le démonstrateur d'une plateforme d'investigation numérique, sous
Windows et Linux : dossiers d'enquête, preuves avec chaîne de conservation, analyse de disques
(images RAW et E01), récupération de fichiers supprimés, chronologie et rapports PDF signés.

*ARGUS DF is a digital forensics platform demonstrator for Windows and Linux: case management, chain
of custody, disk image analysis, deleted file recovery, timelines and signed reports. The interface
is in French.*

## Installer

ARGUS DF demande **Python 3.12**. Kali et d'autres distributions récentes livrent une version plus
neuve ; [uv](https://docs.astral.sh/uv/) installe la bonne à part, sans toucher au système :

```
uv tool install --python 3.12 argus-df
```

## Démarrer

```
argus-df init --admin admin --nom "Administrateur"
argus-df --help
argus-df gui
```

Sous Linux, l'interface graphique a besoin des bibliothèques du bureau (`libegl1`, `libgl1`,
`libxkbcommon0`, `libfontconfig1`, `libdbus-1-3`, `libglib2.0-0`). La ligne de commande s'en passe.

## Licence

Apache 2.0. Les bibliothèques utilisées gardent la leur, dont libewf et Qt (PySide6) sous LGPL.

## Limites

ARGUS DF est un démonstrateur, en version 0. Il n'a reçu aucune certification. Travaillez toujours
sur une copie de la preuve, et recoupez les résultats avec un second outil avant de vous en servir
dans une procédure.
