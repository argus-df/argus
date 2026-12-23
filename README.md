# ARGUS DF

**100 Eyes. One Truth.**

ARGUS DF (Digital Forensics) est le démonstrateur d'une plateforme d'investigation numérique : dossiers d'enquête,
preuves avec chaîne de conservation, analyse disque, récupération, chronologie
et rapports signés.

**Environnement de base : Kali Linux**, avec son propre Python. ARGUS DF tourne aussi sur les autres Linux
et sous Windows.

Installer : `pipx install argus-df`.

- [Toutes les commandes (PDF)](docs/ARGUS-DF-commandes.pdf)
- [Installer sur Kali](docs/kali.md)
- [Feuille de route](docs/feuille-de-route.md) : artefacts Windows, acquisition, déchiffrement, mots de passe,
  mémoire vive, réseau, mobile. Aucun de ces modules n'existe encore.

## Développer

```
uv sync
uv run pytest -v -rs
uv run argus-df gui        # interface graphique
```

Les images de test ne sont pas versionnées. L'image FAT16 est régénérée à
chaque exécution des tests, à l'identique (`scripts/make_fat16_image.py`). Les
images suivantes sont produites sous Linux, automatiquement dans la CI :

- les E01 de référence, par `ewfacquire` (`scripts/make_ewf_images.sh`) ;
- les disques MBR et GPT de la phase 2 (FAT32, NTFS, ext4, exFAT) et les
  sorties de référence de The Sleuth Kit (`scripts/make_corpus.py`,
  `scripts/make_disk_images.sh`). Ces sorties sont produites par les outils TSK
  compilés dans la version qu'embarque pytsk3 (`scripts/build_sleuthkit.sh`).

Sans ces images, les tests qui en dépendent sont ignorés, et la raison est
indiquée.

## Avancement

- Phase 0 — vérification technique : [docs/phase0.md](docs/phase0.md).
- Phase 1 — socle (comptes, habilitations, dossiers, preuves, journal, CLI) : [docs/phase1.md](docs/phase1.md).
- Phase 2 — analyse disque (partitions, arborescence MACB, extraction tracée, types réels, EXIF, recherche) : [docs/phase2.md](docs/phase2.md).
- Phase 3 — récupération (fichiers supprimés, carving, corbeille Windows) : [docs/phase3.md](docs/phase3.md).
- Phase 4 — chronologie (UTC, fuseau déclaré, filtres, export CSV) : [docs/phase4.md](docs/phase4.md).
- Phase 5 — rapports signés (PDF, données JSON, signature Ed25519, vérification) : [docs/phase5.md](docs/phase5.md).
- Module 1 — artefacts Windows : registre (système, clés USB, programmes exécutés, comptes) et navigateurs (historique, téléchargements), versés dans la chronologie : [docs/phase6.md](docs/phase6.md), validation [docs/validation-artefacts.md](docs/validation-artefacts.md).
- Module 2 — acquisition d'un support : image E01 (`ewfacquire`) ou RAW (`dc3dd`) avec empreintes et état du support, inscrite d'office comme preuve, sous trois garde-fous — mandat obligatoire, double validation et habilitation liée à la certification : [docs/phase7.md](docs/phase7.md), validation [docs/validation-acquisition.md](docs/validation-acquisition.md), habilitation [docs/habilitation.md](docs/habilitation.md).
- Interface graphique (EF-61) — dossiers, explorateur, détail hexadécimal, chronologie, rapports : [docs/gui.md](docs/gui.md).
- Distribution — un exécutable par système (PyInstaller), essayé en CI sur le disque MBR ; nom ARGUS DF et commande `argus-df` : [docs/distribution.md](docs/distribution.md).
- Publication sur PyPI — [`argus-df` 0.1.0](https://pypi.org/project/argus-df/), en ligne depuis le 22 décembre 2026, publiée sans jeton (Trusted Publishing) : [docs/publication-pypi.md](docs/publication-pypi.md).
- Kali Linux, environnement de base — tests avec le Python de Kali, installation par pipx, exécutable et validation NIST vérifiés en CI dans le conteneur officiel, sous un compte ordinaire : [docs/kali.md](docs/kali.md).
- Validation de la récupération sur 10 images NIST CFReDS (réussites, 4 faux intacts trouvés puis corrigés, écarts, limites) : [docs/validation-recuperation.md](docs/validation-recuperation.md).
- Formation certifiante : référentiel de compétences, trois scénarios d'exercice (FAT32, NTFS, ext4) et leur corrigé de référence résolu avec ARGUS DF, en attente de relecture par un expert forensic (étape 1) ; mode exercice `argus-df exercice` : paquet à vérité terrain chiffrée, dépôt scellé, correction par bloc identique sous Ubuntu, Windows et Kali (étape 2) ; examen `argus-df examen` : une variante par candidat tirée d'un secret, session chronométrée, rendu signé et vérifié, 20 variantes corrigées juste à chaque modification (étape 3) : [formation/](formation/README.md).

## Licence

ARGUS DF est sous licence [Apache 2.0](LICENSE) ; mention de copyright dans [NOTICE](NOTICE). La licence ne
donne aucun droit sur le nom ni le logo (article 6). Les bibliothèques utilisées gardent leur propre
licence, dont libewf et Qt (PySide6) sous LGPL.
