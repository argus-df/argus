# Phase 2 — Analyse disque

**Résultat : critère de passage atteint le 5 décembre 2026.** Les disques de
référence sont générés par script : un MBR avec FAT32 et NTFS, un GPT avec ext4
et exFAT, et le disque MBR en E01. Sur ces disques, ARGUS retrouve ligne pour
ligne ce que donnent `mmls`, `fls` et `icat` de The Sleuth Kit. L'image est
inchangée après l'analyse, et deux analyses produisent le même export. En
intégration continue, 232 tests passent sur 232 sous Windows et sous Ubuntu,
sans aucun test ignoré.
Exécution : <https://github.com/zedexfasho/argus/actions/runs/47563844871>.

## Ce qui existe

| Exigence | Contenu |
| --- | --- |
| EF-20 Partitions | Tables MBR et GPT lues par TSK. La liste d'ARGUS reproduit celle de `mmls`, y compris les zones non allouées et les métadonnées. Une image sans table de partitions est traitée comme un volume seul. |
| EF-21 Arborescence | Chaque entrée porte : chemin, inode (adresse-type-id sur NTFS), état (alloué, supprimé, réalloué), taille, mode, propriétaire, horodatages MACB à la nanoseconde. Les entrées supprimées, les orphelins et les flux NTFS sont listés. |
| EF-22 Extraction | Un fichier ou un flux est écrit en lecture seule. Une fiche `.provenance.json` l'accompagne : image et son SHA-256, partition, offset, inode, chemin, MACB, SHA-256 extrait comparé à l'index, auteur, date, versions d'ARGUS et de TSK. Rien n'est écrasé, et l'extraction est inscrite au journal. |
| EF-23 Type réel | Une table de signatures couvre JPEG, PNG, PDF, OOXML, OLE2, ZIP, PE, ELF, SQLite, médias, etc. Une extension incohérente est signalée. Le texte, l'inconnu et les extensions génériques (`.bin`, `.dat`) ne donnent lieu à aucune conclusion. |
| EF-24 EXIF | Lu avec Pillow, sans décoder l'image : appareil, modèle, logiciel, dates, coordonnées GPS en degrés décimaux. |
| EF-25 Recherche | Par mot-clé, dans les noms et dans les contenus (UTF-8 et UTF-16), et par liste de SHA-256 connus. |
| EF-12 Lecture seule | Chaque analyse recalcule d'abord l'empreinte de l'image. Si l'image a été modifiée, elle n'est pas analysée : ARGUS la marque « compromise » et inscrit une discordance au journal. |
| EF-13 Chaîne de conservation | Chaque analyse, consultation, extraction, recherche et export est daté, attribué et journalisé, refus compris. |

Commandes : `argus-df evidence analyze | partitions | files | file | extract | search | export`.
Niveau requis : L2 Technicien forensic. L1 enregistre et vérifie, mais n'explore pas.

## Comment la comparaison est faite

1. `scripts/make_corpus.py` génère 15 fichiers synthétiques. On y trouve des types variés, deux extensions trompeuses, une photo avec EXIF et GPS, un nom accentué, une arborescence profonde et deux fichiers à supprimer.
2. `scripts/make_disk_images.sh`, sous Linux, crée les disques, formate chaque partition et copie le corpus. Il ajoute un flux `Zone.Identifier` sur NTFS, puis supprime les deux fichiers.
3. La CI compile les outils de The Sleuth Kit dans **la version même qu'embarque pytsk3** (4.15.0, `scripts/build_sleuthkit.sh`). Elle enregistre ensuite `mmls`, `fls -r -p`, `fls -r -m` et `icat`.
4. Les tests comparent, sous Windows et Ubuntu :
   - les lignes de partitions avec `mmls` ;
   - les lignes de listing avec `fls` (128 lignes sur 4 systèmes de fichiers) ;
   - les lignes au format body avec `fls -m` (horodatages, taille, mode, propriétaire) ;
   - les octets restitués avec `icat` (76 fichiers et flux) ;
   - et, à travers le service, ce qui est stocké dans l'index en base.

## Défauts trouvés par la comparaison, et corrigés

- **Fichiers supprimés sans métadonnées** : pytsk3 ne charge pas l'inode d'un nom non alloué, alors que `fls` le fait. Les fichiers supprimés de NTFS, ext4 et exFAT apparaissaient sans type ni dates. ARGUS recharge désormais l'inode.
- **UID négatif sous Windows** : pytsk3 y rend −1 au lieu de 4294967295. Le body d'ARGUS différait selon le système ; il est désormais normalisé.
- **Flux NTFS jugés sur l'extension du fichier hôte** : `contrat.pdf:Zone.Identifier`, qui est du texte, était signalé comme un faux PDF. Un flux est désormais jugé sur son propre nom.
- **Écart de version de TSK** : l'Ubuntu de la CI fournit TSK 4.12.1, qui ne lit pas les dates de `$MFT` comme TSK 4.15. Ce n'était pas un défaut d'ARGUS. Pour ne mesurer qu'ARGUS, la référence est désormais compilée dans la version embarquée.

## Ce que les tests démontrent aussi

- **Contenu restitué partiellement** : TSK ne restitue rien du flux creux `$BadClus:$Bad` (95 Mio déclarés). `icat` non plus. ARGUS ne calcule pas d'empreinte pour ce flux et l'indique en erreur. Une extraction incomplète ne laisse aucun fichier.
- **Fichier supprimé extrait** : la fiche de provenance porte l'avertissement « intégrité non établie ». Le classement fin (intact, partiel, irrécupérable) relève de la phase 3.
- **Reproductibilité** : deux analyses successives donnent un export JSON identique, une fois retiré le bloc `execution`.
- **Habilitations** : 7 actions sont testées pour 4 profils (administrateur, L1, technicien non affecté, anonyme). Tout est refusé et journalisé. Un dossier clôturé reste consultable mais ne peut plus être réanalysé.
- **Migrations** : Alembic est branché. Une base de la phase 1 est migrée à l'ouverture, et la migration est inscrite au journal (`system.migrate`). Un test vérifie que les migrations et le modèle concordent.

## Limites connues

- **Dates `$FILE_NAME` de NTFS non lues** : ARGUS lit `$STANDARD_INFORMATION`, comme la ligne principale de `fls`. Les lignes « ($FILE_NAME) » du body sont exclues de la comparaison. Elles servent à détecter un antidatage : à prévoir pour la chronologie (phase 4). *Levée en phase 4 : ces lignes sont produites et comparées.*
- **Attributs DOS (caché, système, archive)** : pytsk3 ne les expose pas. Seuls le mode et le propriétaire sont indiqués.
- **Fuseau des dates FAT et exFAT** : TSK les interprète dans le fuseau du poste. La CI tourne en UTC. Sur un poste réglé sur un autre fuseau, ces dates seraient décalées. C'est sans effet au Sénégal (UTC+0), mais à traiter avant tout usage ailleurs. *Levée en phase 4 : ARGUS annule cette conversion.*
- **Recherche par mot-clé** : elle relit l'image, sans index plein texte. Elle ignore les fichiers supprimés et ceux de plus de 256 Mio. Sur NTFS, elle trouve aussi `$MFT` lorsque le fichier y est résident, ce qui est exact.
- **Empreinte de l'image** : elle est recalculée avant chaque analyse, pas avant chaque extraction ni chaque recherche. L'extraction compare en revanche l'empreinte du fichier à celle de l'index.
- **Pas encore de NIST CFReDS** : les disques sont générés et vérifiés contre TSK. Une image publique de référence reste à ajouter, avec la récupération (phase 3).
- **Fichiers système dans l'index** : l'index conserve tout ce que TSK lit, fichiers système compris (`$MFT`, `$FAT1`...). Un filtre d'affichage pour les masquer serait utile.

## Utilisation

```
argus-df login fall
argus-df evidence analyze CASE-2026-001 E-01
argus-df evidence partitions CASE-2026-001 E-01
argus-df evidence files CASE-2026-001 E-01 --incoherents
argus-df evidence files CASE-2026-001 E-01 --supprimes --partition 3
argus-df evidence file CASE-2026-001 E-01 412
argus-df evidence extract CASE-2026-001 E-01 412 --vers extractions/
argus-df evidence search CASE-2026-001 E-01 --mot-cle "virement"
argus-df evidence search CASE-2026-001 E-01 --empreintes connus.sha256
argus-df evidence export CASE-2026-001 E-01 --vers analyse-E-01.json
```
