# Phase 4 — Chronologie

**Résultat : critère de passage atteint le 6 décembre 2026.** Sur les disques de référence, la chronologie d'ARGUS correspond ligne pour ligne à celle de `mactime` (The Sleuth Kit). C'est vrai sur les quatre systèmes de fichiers, dates de l'attribut `$FILE_NAME` de NTFS comprises. Chaque date connue du corpus s'y retrouve. Deux constructions donnent le même CSV.

En intégration continue, 401 tests passent sur 401 sous Windows et sous Ubuntu, sans aucun test ignoré.
Exécution : <https://github.com/zedexfasho/argus/actions/runs/47599395712>.

## Ce qui existe

| Exigence | Contenu |
| --- | --- |
| EF-40 Chronologie | Construite pour un dossier entier, à partir de la dernière analyse de chaque preuve. Les instants sont stockés en UTC, à la nanoseconde. Ils sont affichés dans un fuseau déclaré (base IANA, heure d'été comprise), par défaut celui choisi à la construction et modifiable à chaque consultation. Comme dans `mactime`, les dates égales d'une même entrée forment un seul événement « macb » (m : contenu modifié, a : accès, c : métadonnées changées, b : création). |
| Sources | NTFS `$STANDARD_INFORMATION` (`SI`), NTFS `$FILE_NAME` (`FN`), dates des autres systèmes de fichiers (`FS`), mise à la corbeille Windows lue dans les fichiers `$I` (`CORBEILLE`). |
| EF-41 Filtres et CSV | Période (`--depuis`, `--jusqua`, lues dans le fuseau d'affichage ; une date seule couvre la journée), type (`m`, `a`, `c`, `b`, `suppression`), chemin (texte ou motif `*` `?`), preuve, source, supprimés seulement. L'export CSV est en UTF-8, en lecture seule et n'écrase jamais rien. Il est accompagné d'une fiche `.provenance.json` : chronologie, preuves et empreintes, analyses, filtres, fuseaux, SHA-256 du CSV, auteur, date. |
| EF-13 Chaîne de conservation | Construction, consultation et export sont journalisés, refus compris. L'export inscrit le SHA-256 du CSV au journal. |

Commandes :

```
argus-df timeline build <dossier> --tz Africa/Dakar [--fuseau-source Europe/Paris]
argus-df timeline show <dossier> [--depuis …] [--jusqua …] [--type m] [--chemin "docs/*"] [--preuve E-01] [--source FN] [--supprimes] [--tz …] [--json]
argus-df timeline export <dossier> --vers chronologie.csv [mêmes filtres]
```

Niveau requis : L2 Technicien forensic. Un dossier clôturé garde sa chronologie consultable et exportable, mais on ne peut plus la reconstruire.

## Deux points de méthode

**Heure FAT et exFAT.** Ces systèmes enregistrent l'heure locale de l'appareil, sans fuseau. The Sleuth Kit la convertit avec le fuseau *du poste d'analyse*. Les tests le démontrent : la même image donne 9 heures d'écart entre un poste réglé en UTC et un poste réglé à Tokyo. Un même disque produirait donc une chronologie différente selon le poste, ce qui est inacceptable pour une preuve. ARGUS annule cette conversion et conserve l'heure telle qu'elle est écrite sur le disque. À la construction, il applique le fuseau de l'appareil déclaré par l'enquêteur (`--fuseau-source`, par défaut le fuseau d'affichage). Chaque événement concerné porte la mention « heure locale convertie », avec le fuseau utilisé.

**Dates `$FILE_NAME`.** pytsk3 ne les expose pas. ARGUS lit l'attribut `$FILE_NAME` lui-même et, comme TSK, retient le dernier de la fiche. Ces dates ne sont modifiées que par le système. Un écart avec `$STANDARD_INFORMATION` est l'indice classique d'un antidatage. Les deux sources sont donc présentes dans la chronologie, et chaque événement dit d'où il vient.

## Comment la comparaison est faite

1. La CI applique `mactime -d -y -z UTC` (TSK 4.15, même version que pytsk3) au body de `fls -m` de chaque partition : 616 lignes au total, dont 54 issues de `$FILE_NAME`.
2. ARGUS regroupe les dates à la nanoseconde, `mactime` à la seconde. Chaque événement d'ARGUS est donc ramené à sa seconde. Pour chaque entrée et chaque seconde, les lettres « macb » doivent être exactement celles de `mactime`, sans ligne en plus ni en moins.
3. **Dates absentes.** Quand une entrée a au moins une date, `mactime` publie ses dates nulles sur une ligne datée « 0000-00-00 ». C'est le cas du « c » de FAT et d'exFAT, qui n'existe pas : 81 lignes au total. ARGUS n'en fait pas un événement, car une date absente n'est pas un instant. Ces lignes sont comparées une à une aux dates nulles de l'index.
4. Vérité terrain :
   - chaque fichier conservé du corpus porte sa date de modification connue (30 novembre 2026, 10:00 UTC) sur les quatre systèmes ;
   - les deux mises à la corbeille sont datées comme l'indiquent les fichiers `$I` ;
   - les dates `$FILE_NAME` n'apparaissent que sur NTFS.
5. Fuseau de l'appareil : déclaré `Europe/Paris`, il décale les seuls événements FAT32 et exFAT d'une heure (UTC+1 le 30 novembre). NTFS et ext4 sont inchangés.

## Ce que la phase a corrigé en amont

Les deux limites laissées par la phase 2 sont levées :

- le body d'ARGUS est désormais identique à `fls -m` **en entier**, lignes « ($FILE_NAME) » comprises ;
- les dates FAT et exFAT ne dépendent plus du fuseau du poste d'analyse.

Le format d'export de l'analyse passe en `argus-analyse-v3` (dates `$FILE_NAME`, indicateur d'heure locale par partition).

## Ce que les tests démontrent aussi

- **Heure d'été** : à Paris, une heure qui n'existe pas (29 mars, 02:30) ou qui existe deux fois (25 octobre, 02:30) est lue avec le décalage d'avant le changement, et ce choix est documenté.
- **Reproductibilité** : deux constructions, et même une nouvelle analyse suivie d'une nouvelle construction, donnent un CSV identique octet pour octet. Le CSV ne contient aucun identifiant interne ni aucune date d'exécution.
- **Habilitations** : 3 actions sont testées pour 4 profils (administrateur, L1, technicien non affecté, anonyme). Tout est refusé et journalisé, et aucun fichier n'est écrit. En CLI, l'opérateur L1 reçoit le code 3.
- **Erreurs de saisie** : un fuseau inconnu, une date mal formée, un type ou une source inconnus sont refusés avec un message en français. L'échec est journalisé.
- **Migration** : une base de la phase 3 est migrée à l'ouverture. Les partitions FAT et exFAT déjà analysées y sont marquées « heure locale ».

## Limites connues

- **Corbeille** : les dates de mise à la corbeille proviennent de la récupération (phase 3). Si `argus-df evidence recover` n'a pas été lancé, elles sont absentes, et `timeline build` le signale.
- **Ancienne analyse FAT** : une analyse antérieure à la phase 4 a converti l'heure FAT avec le fuseau du poste d'alors. Sur un poste en UTC (cas du Sénégal), la valeur est juste. Sinon, il faut relancer l'analyse.
- **Heure d'été de l'appareil** : pour une heure FAT ambiguë, l'appareil n'a pas enregistré le décalage qu'il appliquait. ARGUS retient le premier et le dit.
- **exFAT** : le format prévoit un décalage UTC par entrée, que TSK 4.15 ne lit pas. ARGUS ne l'exploite pas non plus et s'en remet au fuseau déclaré.
- **Sources** : seulement les dates des systèmes de fichiers et de la corbeille. Ni EXIF, ni journaux Windows, ni historiques de navigation, ni `$UsnJrnl` ou `$LogFile`. Ces artefacts relèvent d'une chronologie étendue (« super-timeline »), hors du démonstrateur.
- **ext4** : la date de suppression (`dtime`) n'est pas exposée par pytsk3 et n'est pas lue.
