# Phase 0 — Vérification technique

**Résultat : critère de passage atteint le 5 décembre 2026.** Une image E01
compressée, produite par l'outil de référence `ewfacquire`, est lue à
l'identique sous Windows et sous Ubuntu, en intégration continue.
Exécution : <https://github.com/zedexfasho/argus/actions/runs/47544316303>.

## Ce qui a été vérifié

| Vérification | Windows | Ubuntu |
| --- | --- | --- |
| Installation de pytsk3 et libewf-python par `uv sync`, sans compilation | Oui (poste local et CI) | Oui (CI) |
| Image FAT16 détectée, arborescence identique à la vérité terrain | 6/6 tests | 6/6 tests |
| Fichier supprimé retrouvé et contenu identique (SHA-256) | Oui | Oui |
| Image inchangée après analyse | Oui | Oui |
| E01 compressé (deflate) : taille, empreintes MD5/SHA-1 stockées, relecture complète, listing | 4/4 tests | 4/4 tests |
| E01 non compressé : mêmes vérifications | 4/4 tests | 4/4 tests |

Versions : Python 3.12, pytsk3 20260715 (The Sleuth Kit 4.15.0),
libewf-python 20260924, ewfacquire 20140816 (Ubuntu, paquet ewf-tools).

## Méthode

1. `scripts/make_fat16_image.py` écrit une image FAT16 de 20 Mio en Python pur :
   trois fichiers à la racine, un sous-dossier, un PDF nommé `.TXT`, un fichier
   supprimé dont les clusters sont intacts. La vérité terrain (chemins, tailles,
   SHA-256) est écrite à côté. Deux exécutions donnent la même empreinte.
2. `scripts/make_ewf_images.sh` convertit cette image en E01 sous Linux avec
   `ewfacquire`, compressé et non compressé, puis la vérifie avec `ewfverify`.
3. Les tests comparent ce que lit ARGUS à la vérité terrain, puis l'E01 à l'image RAW.

## Constats

- **pyewf sous Windows ne sait pas écrire d'E01** : la roue PyPI est compilée
  sans compression deflate, or les en-têtes EWF sont toujours compressés. La
  **lecture** des E01 compressés fonctionne. Conséquence : ARGUS lit les E01 sur
  les deux systèmes ; produire un E01 (acquisition) se fera avec un outil
  externe ou sous Linux, ce qui est déjà hors périmètre du démonstrateur.
- **TSK remplace la première lettre d'un nom supprimé en FAT par « _ »**
  (`SECRET.DOC` devient `_ECRET.DOC`). C'est une perte réelle du système de
  fichiers ; les rapports devront l'expliquer et ne jamais inventer la lettre.
- **Docker Desktop ne répondait plus sur le poste de développement** : les tests
  Linux passent par GitHub Actions. À relancer pour pouvoir tester Linux en local.
- Avertissement de la CI : plusieurs actions GitHub utilisent encore Node.js 20.
  Sans effet aujourd'hui ; mettre à jour leurs versions à la prochaine occasion.

## Limites de cette phase

- Un seul système de fichiers (FAT16) testé ; NTFS, exFAT et ext4 viennent en phase 2.
- Fichier supprimé contigu et non réécrit : le cas facile. Les cas partiellement
  réécrits et fragmentés viennent en phase 3.
- Pas encore de jeux NIST CFReDS : prévus pour la phase 2.
