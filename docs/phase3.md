# Phase 3 — Récupération

**Résultat : critères d'acceptation atteints le 6 décembre 2026 sur les disques de référence.**

- Fichiers supprimés non réécrits : 27 retrouvés à l'identique sur 28, soit 96,4 % (exigé : 95 %).
- Fichiers réécrits (réalloués ou effacés en partie) : 20 sur 20 classés « partiel » ou « métadonnées seules ». Aucun n'est déclaré intact, et le carving n'en déclare aucun récupéré.
- L'image est inchangée après la récupération.
- Deux récupérations donnent le même export JSON, une fois retiré le bloc `execution`.
- Les habilitations sont testées.

En intégration continue, 357 tests passent sur 357 sous Windows et sous Ubuntu, sans aucun test ignoré.
Exécution : <https://github.com/zedexfasho/argus/actions/runs/47592734547>.

## Ce qui existe

| Exigence | Contenu |
| --- | --- |
| EF-30 Fichiers supprimés | Chaque fichier supprimé dont les métadonnées subsistent reçoit un état : **intact** (contenu relu en entier sur des blocs encore libres, ou résident dans l'entrée NTFS), **partiel** (une partie des blocs réalloués, description incomplète ou contenu de structure invalide), **métadonnées seules** (tous les blocs réalloués, ou aucun bloc décrit). Le motif est rédigé : nombre de blocs réalloués, contrôle de structure, alerte éventuelle. |
| EF-31 Carving | Signatures cherchées dans l'espace non alloué : JPEG, PNG, PDF, ZIP, OOXML (docx, xlsx, pptx), ODF, OLE2 (doc, xls, ppt). La longueur de chaque objet est établie par sa structure, pas par une taille fixe. |
| EF-32 Méthode et confiance | Chaque élément porte sa méthode (« métadonnées du système de fichiers » ou « carving par signature, blocs libres supposés consécutifs »), son état et une confiance : **élevée** si le format a des sommes de contrôle et qu'elles concordent (PNG, ZIP, OOXML), **moyenne** si la structure est cohérente sans somme de contrôle (JPEG, PDF, OLE2), **faible** sinon. Un objet carvé n'est **récupéré** que si sa structure est complète et valide. Sinon il est **altéré** (structure complète mais invalide) ou **fragment** (structure incomplète), toujours en confiance faible. Il s'extrait alors sous un nom suffixé `-ALTERE` ou `-FRAGMENT`, avec un avertissement dans la fiche de provenance. |
| EF-33 Corbeille Windows | Les fichiers `$I` de `$Recycle.Bin` (formats Vista et Windows 10) sont lus : chemin d'origine, taille, date de suppression. Chacun est rattaché à son `$R`. |
| EF-12 Lecture seule | Comme pour l'analyse, l'empreinte de l'image est recalculée avant toute récupération. Une image modifiée est refusée, marquée « compromise », et une discordance est inscrite au journal. |
| EF-13 Chaîne de conservation | La récupération, chaque consultation et chaque extraction sont journalisées, refus compris. L'extraction d'un fichier supprimé porte son état de récupération dans la fiche de provenance. |

Commandes :

```
argus-df evidence recover <dossier> <preuve>
argus-df evidence deleted <dossier> <preuve> [--etat intact|partiel|metadonnees_seules] [--json]
argus-df evidence carved <dossier> <preuve> [--etat recupere|altere|fragment] [--json]
argus-df evidence extract-carved <dossier> <preuve> <id> --vers <répertoire>
argus-df evidence recycle-bin <dossier> <preuve> [--json]
```

Niveau requis : L2 Technicien forensic, comme pour l'analyse. L'export (`argus-df evidence export`, format `argus-analyse-v2`) contient désormais un bloc `recuperation`.

## Comment la mesure est faite

1. **Le corpus porte la vérité terrain.** `scripts/make_corpus.py` attribue un scénario à chaque fichier :
   - **conservé** ;
   - **supprimé** : 7 fichiers effacés en dernier, contenu intact sur le disque ;
   - **réalloué** : 3 fichiers effacés avant qu'un fichier de remplissage n'occupe tout l'espace libre ;
   - **écrasé** : 2 fichiers effacés, puis 4 Kio de leur contenu mis à zéro directement dans la partition, après démontage.

   Il ajoute deux paires `$I`/`$R` de corbeille Windows et un document OLE2 réel (écrit selon la spécification CFB, vérifié avec `olefile`).
2. **Les états sont confrontés au scénario**, sur FAT32, NTFS, ext4 et exFAT. Un « intact » n'est accepté que si son SHA-256 est exactement celui de l'original.
3. **L'allocation des blocs est confrontée à `blkls -l -e`.** pytsk3 n'expose pas le parcours des blocs, donc ARGUS lit lui-même les tables d'allocation :
   - la FAT ;
   - le bitmap d'exFAT ;
   - `$Bitmap` de NTFS ;
   - les bitmaps de groupes d'ext4.

   La lecture reproduit les conventions de TSK 4.15, et le résultat est identique bloc pour bloc sur les quatre systèmes.
4. **Le contenu relu d'un fichier supprimé est confronté à `icat`.** La référence est produite par TSK 4.15, compilé en CI.
5. **Le carving est confronté au corpus.**
   - Tout objet « récupéré » doit être exactement un fichier supprimé du corpus.
   - Tout fichier supprimé carvable et non résident doit être retrouvé.

## Résultats par système de fichiers

| | Supprimés intacts (métadonnées) | Réalloués | Écrasés | Récupérés par carving | Altérés |
| --- | --- | --- | --- | --- | --- |
| FAT32 | 7 / 7 | 3 métadonnées seules | 2 partiels | 6 | PNG, ZIP |
| NTFS | 7 / 7 | 3 métadonnées seules | 2 partiels | 4 (2 fichiers résidents dans la MFT) | PNG, ZIP |
| exFAT | 7 / 7 | 3 métadonnées seules | 2 partiels | 6 | PNG, ZIP |
| ext4 | 0 / 7 (voir limites) | — | — | 6 | PNG, ZIP |

Le fichier non retrouvé est `notes/memo.txt` sur ext4 : du texte, sans signature, donc invisible au carving. Les deux fichiers écrasés (un PNG et un ZIP) sont retrouvés par le carving mais classés « altérés » : leurs sommes de contrôle CRC ne concordent plus. Un JPEG ou un PDF écrasé de la même façon ne serait détecté que si sa structure était touchée. C'est pourquoi leur confiance n'est que moyenne.

Les fichiers supprimés intacts se répartissent ainsi : 3 en confiance élevée, 3 en moyenne et 1 en faible (le texte, que rien ne permet de vérifier).

## Défauts trouvés en cours de route, et corrigés

- **Fichiers supprimés NTFS absents de la référence `icat`** : `fls` les liste sous la forme `-/r` et non `r/r`. Le script de référence est corrigé.
- **Faux « partiel » sur l'image FAT16** : `_ECRET.DOC` n'a pas la signature OLE2 qu'annonce son extension. Une première règle en concluait à une réécriture. En réalité le fichier est intact et seulement mal nommé. Une extension trompeuse n'est donc plus qu'une **alerte**, qui force la confiance à « faible » sans changer l'état.
- **Contrôle PNG arrêté au premier CRC faux** : la longueur de l'objet restait inconnue, et le carving le classait « fragment » au lieu d'« altéré ». Le contrôle va désormais jusqu'à `IEND`.
- **Faux « intact » sur un fichier écrasé par un fichier lui-même supprimé** (validation NIST, [validation-recuperation.md](validation-recuperation.md)) : un fichier A est supprimé, un fichier B reprend ses blocs, puis B est supprimé à son tour. Aucun fichier alloué n'occupant plus ces blocs, A paraissait intact alors qu'ils contiennent les données de B. Les entrées supprimées sont désormais confrontées entre elles : les blocs communs reviennent à la plus récente (date d'activité la plus tardive), qui reste intacte en confiance « faible » sauf somme de contrôle concordante ; l'autre passe en « partiel » ou « métadonnées seules ». Si les dates ne tranchent pas, aucune des deux n'est déclarée intacte.

## Ce que les tests démontrent aussi

- **E01 équivalent au brut** : mêmes états et mêmes objets carvés sur le disque MBR, qu'il soit lu en brut ou en E01.
- **Faux positifs** : un espace libre synthétique est connu octet par octet (bruit, sept formats, un fichier tronqué, un ZIP effacé au milieu). Rien d'autre que les fichiers complets n'y est déclaré récupéré. Un fichier dont un bloc du milieu est alloué à un autre n'est jamais déclaré récupéré.
- **Habilitations** : 6 actions sont testées pour 4 profils (administrateur, L1, technicien non affecté, anonyme). Tout est refusé et journalisé, et aucun fichier n'est écrit. En CLI, l'opérateur L1 reçoit le code 3 sur `recover`, `deleted`, `carved` et `recycle-bin`.
- **Dossier clôturé** : la récupération reste consultable mais ne peut plus être relancée.
- **Extraction** : chaque objet récupéré s'extrait en lecture seule. Son SHA-256 est relu et comparé, et la fiche de provenance indique les blocs d'origine.

## Limites connues

- **ext4 : pas de récupération par métadonnées.** À la suppression, ext4 efface la liste des blocs de l'inode. TSK ne peut donc rien relire, et ARGUS classe ces fichiers « métadonnées seules », ce qui est exact. Seul le carving les retrouve. Sans signature, un texte n'est pas retrouvé. Une récupération par le journal ext4 (`jbd2`) dépasserait le cadre du démonstrateur.
- **FAT et exFAT : chaîne de clusters supposée contiguë.** La FAT d'un fichier supprimé est remise à zéro. TSK et ARGUS supposent donc des clusters consécutifs. Un fichier supprimé fragmenté sur FAT est classé « partiel », au mieux, car aucun « intact » n'est possible sans chaîne. C'est le même comportement que `icat`.
- **Carving contigu.** Les blocs libres sont supposés consécutifs. Un fichier fragmenté donne un objet « altéré » ou un « fragment », jamais un faux « récupéré ». Il n'y a pas de reconstitution par validation de fragments (bifragment gap carving).
- **Fichiers résidents NTFS.** Un petit fichier stocké dans l'entrée `$MFT` n'est pas dans l'espace non alloué. Il est récupéré par les métadonnées tant que l'entrée n'est pas réutilisée, mais pas par le carving.
- **Formats.** Le carving ne cherche ni texte, ni vidéo, ni SQLite, ni exécutables. Les en-têtes ne sont acceptés qu'au début d'un secteur de 512 octets. Un objet est borné à 64 Mio.
- **Espace inter-fichiers (slack) non exploré.**
