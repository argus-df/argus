# ARGUS DF

**100 Eyes. One Truth.**

ARGUS DF (Digital Forensics) est le démonstrateur d'une plateforme d'investigation numérique, conçue
pour Kali Linux : dossiers d'enquête, preuves avec chaîne de conservation, analyse de disques
(images RAW et E01), récupération de fichiers supprimés, chronologie et rapports PDF signés.

*ARGUS DF is a digital forensics platform demonstrator built for Kali Linux: case management, chain of
custody, disk image analysis, deleted file recovery, timelines and signed reports. It also runs on
other Linux distributions and on Windows. The interface is in French.*

## Installer

Sur Kali Linux, avec le Python du système :

```
sudo apt install pipx
pipx ensurepath
pipx install argus-df
```

Ouvrez ensuite un nouveau terminal, pour que la commande `argus-df` soit trouvée.

ARGUS DF tourne aussi sur les autres Linux et sous Windows, avec Python 3.12, 3.13 ou 3.14 :
`pipx install argus-df` ou `uv tool install argus-df`.

## Démarrer

```
argus-df init --admin admin --nom "Administrateur"
argus-df --help
argus-df gui
```

[Toutes les commandes, en PDF](https://github.com/argus-df/argus/blob/main/docs/ARGUS-DF-commandes.pdf).

Sous Linux, l'interface graphique a besoin des bibliothèques du bureau (`libegl1`, `libgl1`,
`libxkbcommon0`, `libfontconfig1`, `libdbus-1-3`, `libglib2.0-0`). La ligne de commande s'en passe.

## Licence

Apache 2.0. Les bibliothèques utilisées gardent la leur, dont libewf et Qt (PySide6) sous LGPL.

## Limites

ARGUS DF analyse des images disque déjà acquises et non chiffrées. L'acquisition, le déchiffrement, les
mots de passe, le registre Windows, les navigateurs, la mémoire vive et le réseau n'en font pas encore
partie : voir la [feuille de route](https://github.com/argus-df/argus/blob/main/docs/feuille-de-route.md).

ARGUS DF est un démonstrateur, en version 0. Il n'a reçu aucune certification. Travaillez toujours
sur une copie de la preuve, et recoupez les résultats avec un second outil avant de vous en servir
dans une procédure.
