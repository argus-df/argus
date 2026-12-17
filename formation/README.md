# Formation ARGUS DF : référentiel et scénarios d'exercice

Étapes 1 et 2 de la formation certifiante (cahier des charges, section 8.5) : un référentiel de
compétences et trois scénarios d'exercice, faisables avec ARGUS DF, à faire relire par un
expert forensic ; le mode exercice d'ARGUS DF, qui les corrige automatiquement.

| Pièce | Rôle |
| --- | --- |
| [referentiel.md](referentiel.md) | six blocs de compétences, niveaux, règle de réussite |
| [grille-rapport.md](grille-rapport.md) | notation humaine du rapport (C5) et des questions ouvertes (C6) |
| [scenarios/](scenarios/) | trois exercices : `scenario.json` (disque, fichiers, questions) et `enonce.md` (ce que reçoit le candidat) |
| [relecture-expert.md](relecture-expert.md) | ce qu'on demande à l'expert, et le suivi de ses remarques |

## Construire un paquet d'exercice (formateur)

Linux, droits root pour l'image (partitions et montages en boucle) :

```
uv run --with pillow --no-project python scripts/make_scenario.py contenus formation/scenarios/s1-cle-usb /tmp/s1
sudo python3 scripts/make_scenario.py image formation/scenarios/s1-cle-usb /tmp/s1
uv run python scripts/corrige_scenario.py formation/scenarios/s1-cle-usb /tmp/s1
uv run python scripts/make_scenario.py paquet formation/scenarios/s1-cle-usb /tmp/s1
```

- `/tmp/s1/paquet/` : **ce que reçoit le candidat** (EF-70). L'énoncé, l'image, un manifeste
  public (questions, barème, empreinte de chaque fichier) et `verite.chiffree` : le scénario
  complet et la vérité terrain, chiffrés en AES-256-GCM.
- `/tmp/s1/cle-de-correction.txt` : la clé du paquet. **Le formateur la garde**, et ne la
  donne qu'une fois les réponses déposées.
- `/tmp/s1/verite-terrain.json` : les réponses attendues, en clair. Ne jamais la remettre.
- `/tmp/s1/corrige/` : réponses du corrigé de référence, leur note, le rapport signé.

Le chiffrement authentifie aussi le manifeste : retoucher une question ou un barème rend la
vérité indéchiffrable, et chaque ouverture du paquet contrôle l'empreinte de l'image.

## Mode exercice (candidat), correction automatique (EF-71, EF-75)

```
argus-df exercice ouvrir   <paquet> --modele reponses.json   # contrôle le paquet, présente l'exercice
argus-df exercice soumettre <paquet> reponses.json           # dépôt scellé au journal d'audit
argus-df exercice corriger <paquet> [--vers correction.json] # demande la clé de correction
```

- **Dépôt scellé.** Une copie des réponses est gardée dans l'espace ARGUS et son empreinte
  inscrite au journal. Corriger, c'est corriger ce dépôt : une copie modifiée après coup est
  refusée. Chaque nouveau dépôt prend le numéro suivant (`--soumission N` pour en corriger un
  ancien) ; les dépôts d'un compte ne sont visibles que de ce compte.
- **Correction.** Résultat par bloc de compétences, chaque écart expliqué (« intact au lieu de
  partiel »), fautes éliminatoires signalées. Le rapport et les questions ouvertes restent au
  correcteur : `--notes notes.json` (`{"Q9": 5}`) complète la note.
- **Même résultat partout.** Le document de correction ne contient ni date ni chemin local. La
  CI produit celui des trois exercices sous Ubuntu et exige le même, octet pour octet, sous
  Windows et sous Kali ([scripts/exercice_bout_en_bout.py](../scripts/exercice_bout_en_bout.py)).
- **Ce que le chiffrement ne fait pas.** Il empêche le candidat de lire la vérité dans le paquet,
  pas de recevoir la clé d'un tiers : pour un examen, la clé reste chez l'examinateur et les
  dépôts sont horodatés et signés (étape 3, EF-73 et EF-74).

La CI (jobs « Formation ») reconstruit les trois images à chaque modification, échoue si le
corrigé de référence n'obtient pas tous les points notés automatiquement, puis rejoue le mode
exercice par la CLI sur Ubuntu, Windows et Kali. L'artefact `formation-paquets` contient les
paquets et leurs clés : ce sont des exercices d'entraînement, publics par construction.

## Limites de cette version

- **Sujets publics.** Ces trois scénarios servent à l'entraînement : leurs réponses se déduisent
  du dépôt. L'examen utilisera des variantes générées par candidat, à graine secrète (étape 3,
  EF-72).
- **Images non déterministes.** Deux générations du même scénario donnent des images
  différentes (identifiants de volume, dates système) : la vérité terrain accompagne toujours
  son image, et l'empreinte attendue est celle de l'image remise.
- **Porte dérobée simulée.** Celle de l'exercice 3 n'exécute rien. Un vrai échantillon serait
  mis en quarantaine par les antivirus des candidats (c'est arrivé en écrivant ce scénario).
- **Pièges d'honnêteté sur formats à somme de contrôle seulement.** Le premier corrigé de
  l'exercice 2 a échoué : un PDF dont 4 Kio avaient été mis à zéro dans un flux de données était
  classé « intact, confiance moyenne » par ARGUS DF. C'est la limite documentée de ce niveau de
  confiance (structure contrôlée, pas le contenu des flux). Un candidat qui suit l'outil ne doit
  pas être éliminé pour cela : le fichier écrasé est désormais un document Office (sommes CRC).
  La leçon elle-même, « confiance moyenne ne veut pas dire contenu vérifié », est un bon sujet de
  question ouverte (bloc C6) pour une prochaine version.
- **Pas encore relu** par un expert forensic : c'est le critère de passage de l'étape 1.
