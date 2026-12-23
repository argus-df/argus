# Module 2 — Acquisition d'un support en image forensique

Deuxième ajout à la cible d'ARGUS DF (feuille de route, 22 décembre 2026). Jusqu'ici ARGUS partait
d'une image **déjà acquise** (`evidence add` enregistre un conteneur RAW/E01 existant). Ce module
**crée l'image** à partir d'un support — un disque physique, ou un fichier source pour un essai — avec
ses empreintes et l'état du support, puis l'**inscrit d'office comme preuve** du dossier.

C'est le **premier module qui touche à la preuve d'origine** : il arrive donc avec ses garde-fous. Il
se range au niveau **L3 Expert forensic**.

## Garde-fous

- **Mandat obligatoire.** `acquisition request` refuse si le dossier n'a pas de référence légale
  (`case create --reference`). Le mandat est revérifié à l'exécution. Ailleurs dans ARGUS, la
  référence reste facultative : seule l'acquisition l'exige.
- **Double validation.** Un expert L3 demande (`acquisition request`), un **autre** L3 approuve
  (`case approve`, comme la clôture d'un dossier). L'exécution (`acquisition run`) n'a lieu que sur une
  demande approuvée, et une demande ne s'exécute qu'une fois. La demande réutilise le modèle
  `Approval` (nouveau champ `params`, qui porte source, format, scellé, bloqueur déclaré…) ; elle
  apparaît dans `case show` parmi les demandes en attente, sans code supplémentaire.
- **Journal complet.** Chaque exécution inscrit au journal l'outil et sa version, la source, les
  empreintes **en entrée** (source) **et en sortie** (conteneur produit), le résultat de la
  vérification et le bloqueur déclaré.
- **Preuves du dossier seulement.** L'image produite devient une preuve du dossier ; aucune cible
  distante, aucun service en ligne.

Le **registre d'habilitation/certification** (l'administrateur atteste la personne avant de lui ouvrir
ces commandes) est transverse aux modules 2 à 4 : c'est une étape dédiée, hors de ce module.

## Lecture seule et bloqueur d'écriture — ce qu'ARGUS garantit, et ce qu'il ne garantit pas

ARGUS **ne peut pas garantir** un bloqueur d'écriture matériel. Ce qu'il fait :

- il ouvre la source en **lecture seule** et pilote des outils qui n'écrivent jamais dessus ;
- il **journalise la déclaration** de l'opérateur (`--bloqueur "<modèle / aucun>"`) ; il ne prétend
  jamais bloquer l'écriture lui-même ;
- il **revérifie** l'image produite (voir plus bas).

L'acquisition d'un **vrai disque physique exige les droits root** (lecture du périphérique bloc). Les
tests et la CI acquièrent depuis une **source-fichier** — l'image FAT16 bâtie à la volée — ce qui
éprouve toute la chaîne sans matériel ni root.

## Les outils pilotés

ARGUS ne réécrit pas l'imagerie, il pilote les outils de référence
([`forensics/acquire.py`](../src/argus/forensics/acquire.py), sous-processus, liste d'arguments, jamais
de shell) :

| Format | Outil | Empreintes | Vérification |
| --- | --- | --- | --- |
| **E01** | `ewfacquire` (paquet `ewf-tools`), options du corpus : `-f encase6 -m fixed -M physical -d sha1 -c best` | MD5 + SHA-1 de la source **inscrites dans le conteneur** | les empreintes inscrites doivent égaler celles recalculées indépendamment sur la source |
| **RAW** | `dc3dd` | MD5/SHA-1/SHA-256 au vol | l'image doit être **identique octet pour octet** (même SHA-256 que la source) |

L'état d'un périphérique bloc (modèle, numéro de série, taille, santé SMART) est relevé en meilleur
effort par `hdparm -I` et `smartctl -i -H` ; une sortie illisible ou un outil absent n'est **jamais
fatal** et ne s'applique pas à une source-fichier.

## Le service

[`services/acquisition.py`](../src/argus/services/acquisition.py), calqué sur l'analyse et la
récupération ; tout passe par `core/operations.operation` (permission + journal dans la même
transaction) :

- `request` → L3 + mandat, crée l'`Approval` (`action="acquisition"`).
- l'approbation passe par la `cases.approve` généralisée (elle aiguille selon `approval.action` :
  `case.close` clôture, `acquisition` passe la demande à « approuvée ») — une seule commande,
  `case approve`.
- `run` → sous `acquisition.run` : relit la demande approuvée, revérifie le mandat, relève l'état du
  support, lance l'outil, **rouvre l'image produite** et recalcule SHA-256/SHA-512
  ([`core/hashing.hash_files`](../src/argus/core/hashing.py)) ; pour l'E01, relit les empreintes
  inscrites ([`forensics/image.ewf_stored_hashes`](../src/argus/forensics/image.py)) ; **compare** →
  `verify_status` (`ok` ou `discordance`, journalisé). Puis **inscrit la preuve** (format, segments,
  empreintes, scellé de la demande) et lie `Acquisition.evidence_id`. La preuve s'analyse, se vérifie
  et se récupère ensuite comme toute autre.
- `list` / `show` → état des acquisitions du dossier (`acquisition.view`, L3).

Table `Acquisition` et colonne `Approval.params` : migration
[`0007_phase7.py`](../src/argus/migrations/versions/0007_phase7.py).

## Limites

- **Pas de bloqueur matériel garanti.** Voir ci-dessus : ARGUS déclare et journalise, il ne bloque
  pas. Une discordance à la vérification est inscrite (`discordance`) et signalée, jamais masquée.
- **Vrai disque = root.** Hors source-fichier, l'acquisition d'un périphérique bloc exige root ; la CI
  n'éprouve pas encore un périphérique en boucle sous root (prévu, hors périmètre minimal).
- **Hors module.** Acquisition à chaud d'un système en marche, découpage réseau, onglet GUI dédié et
  section d'acquisition du rapport signé : à venir.

Validation : [validation-acquisition.md](validation-acquisition.md).
