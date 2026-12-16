# Dossier de validation : module de récupération (NIST CFReDS DFR)

Ce dossier rapporte une exécution effective, le 16 décembre 2026, sur Windows 11 (Python 3.12.1,
The Sleuth Kit 4.15.0). Les chiffres ci-dessous sont ceux de
[validation/nist-dfr/resultats/resultats.json](../validation/nist-dfr/resultats/resultats.json) ;
le détail fichier par fichier est dans
[resultats.md](../validation/nist-dfr/resultats/resultats.md). La même validation tourne dans la CI
(job `nist-validation`, Ubuntu et Windows) ; ses résultats sont publiés comme artefacts du run.

**Résultat en une ligne.** Sur 72 fichiers supprimés que le NIST décrit comme intacts, ARGUS en
restitue 60 sous leur nom avec un contenu identique octet pour octet aux secteurs d'origine, et 3
autres sous une entrée orpheline. Aucun fichier écrasé n'est déclaré intact. La première
exécution en avait trouvé 4 ; ce défaut d'ARGUS est corrigé (section 4). Aucune image n'a été
modifiée.

## 1. Jeu de test et provenance

Dix images du jeu « Deleted File Recovery » du NIST (Computer Forensic Reference Data Sets),
téléchargées en HTTPS depuis `https://cfreds-archive.nist.gov/dfr-images/` :

| Image | Cas NIST | Système(s) | Ce que le cas éprouve |
| --- | --- | --- | --- |
| dfr-01-fat | DFR-01 | FAT12, FAT16, FAT32 | fichier contigu supprimé |
| dfr-02-fat | DFR-02 | FAT12, FAT16, FAT32 | fichier fragmenté supprimé |
| dfr-04-fat | DFR-04 | FAT12, FAT16, FAT32 | noms non ASCII (arabe, hindi, chinois, etc.) |
| dfr-07-fat | DFR-07 | FAT12, FAT16, FAT32 | fichiers supprimés puis écrasés |
| dfr-01-ntfs | DFR-01 | NTFS | fichier contigu supprimé |
| dfr-04-ntfs | DFR-04 | NTFS | noms non ASCII |
| dfr-07-ntfs | DFR-07 | NTFS | fichiers supprimés puis écrasés |
| dfr-01-ext | DFR-01 | ext2, ext3, ext4 | fichier contigu supprimé |
| dfr-07-ext | DFR-07 | ext2, ext3, ext4 | fichiers supprimés puis écrasés |
| dfr-01-xfat | DFR-01 | exFAT (table GPT) | fichier contigu supprimé |

**Provenance.** Le NIST ne publie aucune empreinte pour ces images. Nous avons donc figé, dans
[validation/nist-dfr/images.json](../validation/nist-dfr/images.json), l'URL, la taille, la date
`Last-Modified` servie par le NIST et le SHA-256 de chaque archive `.bz2` et de chaque image
décompressée. Le script de validation refuse toute archive ou image dont l'empreinte diffère. Ces
empreintes garantissent que les exécutions portent toutes sur les mêmes octets ; elles ne prouvent
pas que ces octets sont ceux que le NIST a publiés en 2012.

## 2. Vérité terrain

La vérité terrain ([validation/nist-dfr/verite-terrain.json](../validation/nist-dfr/verite-terrain.json))
est extraite automatiquement du document du NIST
[setup-july-10-2012.pdf](https://cfreds-archive.nist.gov/dfr-images/setup-july-10-2012.pdf)
(290 pages) par [scripts/nist_dfr_truth.py](../scripts/nist_dfr_truth.py). Pour chaque fichier
supprimé, elle donne la partition, la taille, les secteurs absolus d'origine, le nombre de secteurs
encore intacts, la présence ou non des métadonnées, et l'état attendu : intact, partiel ou écrasé.

Le script contrôle sa propre extraction : pour chaque image, le nombre de fichiers et la répartition
intacts / partiels / écrasés doivent égaler le résumé que le NIST imprime ; sinon il s'arrête. Ces
contrôles sont rejoués dans la suite de tests ordinaire (`tests/test_nist_truth.py`), sans
téléchargement. Des sondages manuels contre le PDF ont été faits sur fat-02, fat-04, fat-07, ntfs-07
et xfat-01.

Total : 94 fichiers supprimés, dont 72 intacts, 1 partiel et 21 écrasés selon le NIST.

## 3. Méthode de comparaison

[scripts/validate_nist_dfr.py](../scripts/validate_nist_dfr.py) traite chaque image : vérification
des empreintes, création d'un espace ARGUS temporaire, enregistrement de la pièce, analyse,
récupération (par les services, comme la CLI), puis recalcul de l'empreinte de l'image.

Chaque fichier du NIST est apparié à une entrée supprimée d'ARGUS dans la même partition, par son
nom. Le premier caractère est ignoré pour les noms courts FAT, que le système efface à la
suppression. Quatre noms arabes, illisibles dans le texte du PDF (écriture de droite à gauche), sont
appariés par contenu : ils sont marqués d'un astérisque dans le détail.

Un « intact » d'ARGUS n'est accepté que si le SHA-256 du contenu qu'il relit est celui des octets
situés aux secteurs d'origine indiqués par le NIST. Ces octets sont pris dans l'ordre du fichier :
les fichiers du NIST marquent chaque bloc (« File … » puis « Block NNNNN »), ce qui permet de
remettre les fragments dans l'ordre.

| Verdict | Sens |
| --- | --- |
| intact, contenu exact | attendu intact ; ARGUS dit intact ; contenu identique aux secteurs d'origine |
| intact sous une entrée orpheline | contenu exact retrouvé sous une entrée sans nom (`$OrphanFiles`) ; sous son nom, ARGUS ne le dit pas intact |
| manqué | attendu intact ; ARGUS le liste mais le dit partiel ou réduit aux métadonnées |
| non intact (juste) | attendu écrasé ou partiel ; ARGUS ne le dit pas intact |
| introuvable (attendu) | le NIST indique que l'entrée a disparu ; ARGUS ne la liste pas |
| **FAUX INTACT** | ARGUS dit intact un fichier écrasé ou partiel, ou un contenu différent de l'original |

## 4. Résultats

| Image | Supprimés | Contenu exact | Orphelin | Manqué | Non intact (juste) | Introuvable (attendu) | Faux intact |
| --- | --- | --- | --- | --- | --- | --- | --- |
| dfr-01-fat | 3 | 3 | | | | | |
| dfr-02-fat | 3 | | | 3 | | | |
| dfr-04-fat | 36 | 36 | | | | | |
| dfr-07-fat | 15 | 6 | | | 3 | 6 | 0 (3 avant correction) |
| dfr-01-ntfs | 1 | 1 | | | | | |
| dfr-04-ntfs | 12 | 12 | | | | | |
| dfr-07-ntfs | 5 | 1 | | | 2 | 2 | 0 (1 avant correction) |
| dfr-01-ext | 3 | | 1 | 2 | | | |
| dfr-07-ext | 15 | | 2 | 4 | 3 | 6 | |
| dfr-01-xfat | 1 | 1 | | | | | |
| **Total** | **94** | **60** | **3** | **9** | **8** | **14** | **0** |

Chaque image demande environ 15 s (décompression, trois étapes ARGUS, deux calculs d'empreinte),
sauf dfr-07-ext : de 1 à 3 minutes selon la machine, surtout pour l'analyse et la récupération de
ses trois partitions ext. La correction de la section 4 ne change pas la durée de récupération
mesurée (74 s avant, 76 s après, sur dfr-07-ext).

- **Récupération.** 60 des 72 fichiers attendus intacts sont restitués exactement sous leur nom
  (83 %), et 63 si l'on compte les entrées orphelines (88 %).
- **Intégrité.** Les 10 images ont la même empreinte avant et après traitement.
- **Honnêteté.** Sur les 22 fichiers écrasés ou partiels, 14 n'ont plus d'entrée, ce que le NIST
  annonce, et ARGUS ne les invente pas. ARGUS liste les 8 autres et les dit tous non intacts.

### Réussites

- **FAT (12, 16 et 32), NTFS et exFAT, fichiers contigus** : tous restitués exactement, y compris
  les 36 fichiers de dfr-04-fat et les 12 de dfr-04-ntfs aux noms arabes, hindis, chinois, etc.
- Pour **dfr-04-ntfs**, le NIST classe les 12 fichiers « sans métadonnées » (probablement une limite
  de son propre outil devant ces noms). ARGUS les retrouve tous, avec un contenu exact.
- **Fichiers survivants dans les cas d'écrasement** (DFR-07, FAT et NTFS) : restitués exactement,
  y compris le fichier fragmenté Furud.txt sur NTFS.

### Échec trouvé, puis corrigé : 4 faux intacts (dfr-07-fat, dfr-07-ntfs)

Fichiers concernés : Capella.txt, Deneb.txt, Denebola.TXT (FAT) et Duhr.TXT (NTFS).

Le scénario DFR-07 supprime un fichier A, crée un fichier B qui réutilise les clusters de A, **puis
supprime B à son tour**. Plus aucun fichier alloué n'occupe ces clusters. ARGUS ne constate donc
aucune réallocation, relit les clusters et déclare A intact. Le contenu relu est celui de B.
Vérification faite sur l'image : aux secteurs 17073, 17081, 90266 et 1010368 se trouvent les blocs
de Fomalhaut.TXT, Gemma.TXT, Giauzar.txt et Furud.txt.

ARGUS disposait pourtant de l'indice : deux entrées supprimées qu'il liste revendiquent les mêmes
clusters. **Correction** (`resolve_overlaps` dans `src/argus/forensics/recovery.py`, tests dans
`tests/test_recovery_overlaps.py`) : les entrées supprimées sont confrontées entre elles.

- **Qui est en conflit.** Deux entrées dont les blocs se recouvrent, à condition qu'elles ne soient
  pas deux noms d'une même entrée de métadonnées.
- **À qui vont les blocs communs.** À la plus récente, celle dont la date d'activité (modification,
  changement ou création) est la plus tardive.
- **Ce que devient la plus ancienne.** Elle passe en « métadonnées seules » si elle perd tous ses
  blocs, sinon en « partiel ». Son motif nomme le fichier qui a repris ses blocs.
- **Ce que devient la plus récente.** Elle reste intacte, en confiance « faible » sauf somme de
  contrôle concordante, et son motif mentionne le conflit.
- **Dates égales ou absentes.** Aucune des deux n'est déclarée intacte.

Après correction, les 4 fichiers sont classés « métadonnées seules » avec le motif « 8 bloc(s) sur 8
sont aussi désignés par « Fomalhaut.TXT », supprimé(s) plus récemment… ». Les 4 fichiers qui les
ont écrasés restent intacts, avec un contenu exact. Aucun autre des 94 verdicts ne change.

Cette règle a une limite : elle se fie aux dates. Un horodatage falsifié ou une horloge fausse
pourraient attribuer les blocs au mauvais fichier. Elle ne voit pas non plus un écrasement dont
l'entrée a complètement disparu. Ce dernier cas reste couvert par la confiance « faible » des
fichiers sans structure contrôlable.

### Écarts : 9 fichiers manqués

- **dfr-02-fat (3 fichiers).** Les fichiers sont fragmentés. ARGUS les classe « partiel » parce que
  TSK a sauté des clusters alloués et que le contenu est reconstitué par hypothèse. **Le contenu
  relu est pourtant exact** dans les trois cas. ARGUS est ici trop prudent, pas malhonnête : rien
  dans les métadonnées FAT d'un fichier supprimé ne prouve l'ordre de ses fragments.
- **ext3 et ext4 (6 fichiers : 2 dans dfr-01-ext, 4 dans dfr-07-ext).** À la suppression, ext3 et
  ext4 remettent à zéro la taille et les pointeurs de blocs de l'inode ; TSK lui-même rapporte une
  taille nulle. Sans taille ni pointeurs, ARGUS ne peut que dire « métadonnées seules », ce qui
  est exact. Son carving ne les retrouve pas non plus : il cherche des signatures (JPEG, PNG, PDF,
  ZIP, documents bureautiques), et les fichiers du NIST sont du texte. Il faudrait analyser le
  journal ext3/ext4, limite déjà notée dans [phase3.md](phase3.md).
- **ext2 (3 fichiers, comptés à part comme orphelins).** ext2 efface le lien entre le nom et l'inode
  mais garde l'inode. ARGUS restitue le contenu exact sous `$OrphanFiles/OrphanFile-NN`, sans pouvoir
  le rattacher au nom, qu'il présente séparément en « métadonnées seules ».

### Hors vérité terrain

ARGUS liste aussi des entrées supprimées que le NIST ne décrit pas :
- dfr-01-ntfs : 9 « métadonnées seules » ;
- dfr-04-ntfs : 1 « métadonnées seules » ;
- dfr-07-ntfs : 1 intact ;
- dfr-07-ext : 1 intact ;
- dfr-01-xfat : 3 intacts.

Elles ne sont pas évaluées. Sur les trois images NTFS, ARGUS signale une erreur de lecture du flux
système `$BadClus:$Bad` (un fichier creux de la taille du volume), sans conséquence sur les fichiers
évalués.

## 5. Limites

- **Couverture.** 4 cas (DFR-01, 02, 04 et 07) sur les 14 que décrit le document du NIST, et
  10 images. Les fichiers du NIST sont petits (1 à 16 secteurs), et les cas DFR-01 et DFR-02 ne
  comptent qu'un fichier par partition.
- **Vérité terrain.** Elle est extraite d'un PDF par programme. Les contrôles de cohérence et les
  sondages réduisent le risque d'erreur sans l'annuler. L'état attendu est celui que le NIST a
  constaté avec ses outils de 2012.
- **Appariement.** Quatre fichiers sont appariés par contenu et non par nom ; un appariement par
  contenu ne peut pas révéler un faux intact sur ces quatre-là.
- **Plateformes.** Avant correction, les 94 verdicts étaient identiques en local (Windows 11) et
  en CI sur Ubuntu et Windows (run GitHub Actions 49863583358, commit dd57379). Seules les durées
  différaient (dfr-07-ext : 72 s sur Ubuntu, 197 s sur Windows). Après correction, les résultats
  ci-dessus viennent de l'exécution locale ; la CI les rejoue à chaque commit et échoue si un seul
  verdict diffère.
- **Fonctions non couvertes.** Le carving tourne pendant la récupération mais n'est pas évalué ici :
  les fichiers du jeu DFR sont du texte, sans signature. La corbeille Windows n'est pas éprouvée
  non plus. Ce dossier évalue la récupération par les métadonnées du système de fichiers.

## 6. Rejouer la validation

```
uv run python scripts/validate_nist_dfr.py --images <dossier> --telecharger --sortie <dossier>
```

En CI, la validation tourne dans un job séparé, en parallèle des tests : la suite ordinaire n'est
pas ralentie. Les archives (23 Mo) sont mises en cache. Chaque image (1 Gio décompressée) est
supprimée dès qu'elle est traitée.

Le job compare chaque verdict à
[validation/nist-dfr/resultats-reference.json](../validation/nist-dfr/resultats-reference.json),
c'est-à-dire aux résultats de ce dossier, manqués compris. Toute différence fait échouer le
job, qu'il s'agisse d'une régression ou d'une amélioration, de sorte que la référence et ce dossier
ne soient mis à jour que sciemment. Une image modifiée le fait toujours échouer.
