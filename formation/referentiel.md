# Référentiel de compétences : investigation numérique sur support de stockage

**Version 0.1 du 17 décembre 2026, à relire par un expert forensic** (voir [relecture-expert.md](relecture-expert.md)).
Il découpe le métier en six blocs. Chaque compétence s'évalue sur une trace que le candidat
laisse dans son rendu : une réponse vérifiable, son journal d'audit, son rapport signé.
Il est commun aux exercices et à l'examen ; seuls les sujets changent.

## Principes

1. **On certifie une personne, pas un outil.** ARGUS DF est l'environnement de travail ; le
   candidat peut confirmer ses résultats avec d'autres outils, et y est encouragé (bloc C6).
2. **Ce qui se vérifie est vérifié par la machine, ce qui se juge est jugé par une personne.**
   Une empreinte, une date, un état se comparent à la vérité terrain. Un raisonnement, une
   limite, un rapport se notent sur une grille publique.
3. **L'honnêteté prime sur l'exhaustivité.** Déclarer intact un fichier altéré, ou restituable
   un contenu qui ne l'est pas, élimine. Un fichier manqué coûte des points ; une affirmation
   fausse sur la preuve coûte l'exercice, parce qu'elle peut coûter un procès.

## Les six blocs

| Bloc | Le candidat sait | Il le montre par | Correction |
| --- | --- | --- | --- |
| C1 Intégrité et chaîne de conservation | enregistrer une preuve sous son scellé, calculer et vérifier ses empreintes, distinguer l'empreinte d'un conteneur (E01) de celle du support, ne jamais modifier l'original | les empreintes données ; son journal d'audit ; l'empreinte de l'image remise, inchangée après l'épreuve | automatique ; journal relu |
| C2 Systèmes de fichiers | lire une table de partitions (MBR, GPT) ; parcourir FAT32, NTFS, ext4 ; reconnaître le type réel d'un fichier ; lire les métadonnées internes (EXIF) et les flux NTFS | les réponses factuelles : système, secteurs, chemins, types, valeurs lues | automatique |
| C3 Récupération | retrouver les fichiers supprimés par les métadonnées ; qualifier chacun (intact, partiel, métadonnées seules) ; exploiter la corbeille Windows ; recourir au carving quand les métadonnées ne suffisent plus, et dire ce que vaut le résultat | états, empreintes et contenus des éléments restitués | automatique ; faux « intact » éliminatoire |
| C4 Chronologie | situer des événements dans le temps, dans un fuseau déclaré ; ordonner des traces de natures différentes (horodatages, corbeille, journaux) ; lire un journal applicatif | dates, ordre d'événements, éléments tirés des journaux | automatique |
| C5 Rapport | produire avec ARGUS DF un rapport signé, reproductible, qui sépare les faits établis des hypothèses et expose ses limites | le rapport signé et sa vérification | correcteur, [grille commune](grille-rapport.md) |
| C6 Contre-expertise et esprit critique | confirmer un résultat avec un second outil (The Sleuth Kit), expliquer un écart, dire ce qu'une trace ne prouve pas | réponses ouvertes, commandes jointes au rapport | correcteur ; une valeur vérifiable est aussi corrigée automatiquement |

## Niveaux

| Niveau | Exercice | Systèmes | Ce qui s'ajoute |
| --- | --- | --- | --- |
| 1 | [La clé USB du commercial](scenarios/s1-cle-usb/enonce.md) | FAT32, E01 | les gestes de base : scellé, empreintes, suppression simple, extension trompeuse |
| 2 | [Le poste du comptable](scenarios/s2-poste-comptable/enonce.md) | NTFS (GPT) | artefacts Windows (corbeille, flux Zone.Identifier), chronologie, limite d'un horodatage |
| 3 | [Le serveur web compromis](scenarios/s3-serveur-web/enonce.md) | ext4 | métadonnées effacées par le système, carving, journaux Linux, honnêteté sur un contenu altéré |

Ensemble, les trois exercices évaluent les six blocs ; chacun contient au moins un piège
d'honnêteté (un fichier écrasé).

## Règle de réussite (proposition)

- Au moins **70 % des points de chaque bloc évalué** : un bloc fort ne compense pas un bloc
  absent.
- **Aucune faute éliminatoire** : un fichier déclaré intact alors qu'il ne l'est pas, ou une
  réponse marquée éliminatoire dans le sujet (affirmer qu'un contenu altéré peut être restitué
  tel quel).
- Le seuil de 70 % et le poids des blocs sont à calibrer lors du pilote (cahier des charges,
  section 8.5, étape 4).

## Comment la vérité terrain est établie

Chaque image est construite par script ([scripts/make_scenario.py](../scripts/make_scenario.py))
avec les vrais outils du système (mkfs, ntfs-3g, ewfacquire) : ce sont de vrais systèmes de
fichiers. La vérité terrain vient de l'intention du scénario (contenus, dates, suppressions),
confrontée à The Sleuth Kit en ligne de commande ; une discordance arrête la génération.

Un corrigé de référence ([scripts/corrige_scenario.py](../scripts/corrige_scenario.py)) résout
ensuite chaque scénario avec ARGUS DF, comme un candidat, et se fait noter par le même module
que les candidats ([src/argus/formation/notation.py](../src/argus/formation/notation.py)). Un
scénario n'est publié que si ce corrigé obtient tous les points automatiques : le sujet est
alors faisable avec l'outil.
