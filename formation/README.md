# Formation ARGUS DF : référentiel et scénarios d'exercice

Étapes 1 à 3 de la formation certifiante (cahier des charges, section 8.5) : un référentiel de
compétences et trois scénarios d'exercice, faisables avec ARGUS DF, à faire relire par un
expert forensic ; le mode exercice d'ARGUS DF, qui les corrige automatiquement ; les sujets
d'examen, une variante par candidat, passés en session chronométrée et rendus signés.

| Pièce | Rôle |
| --- | --- |
| [referentiel.md](referentiel.md) | six blocs de compétences, niveaux, règle de réussite |
| [grille-rapport.md](grille-rapport.md) | notation humaine du rapport (C5) et des questions ouvertes (C6) |
| [scenarios/](scenarios/) | trois exercices : `scenario.json` (disque, fichiers, questions, variantes) et `enonce.md` (ce que reçoit le candidat) |
| [relecture-expert.md](relecture-expert.md) | ce qu'on demande à l'expert, et le suivi de ses remarques |
| [pilote.md](pilote.md) | organiser l'examen pilote (étape 4, à venir) : sujets, surveillant, candidat, calibrage |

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
  dépôts sont horodatés et signés (examen, ci-dessous).

La CI (jobs « Formation ») reconstruit les trois images à chaque modification, échoue si le
corrigé de référence n'obtient pas tous les points notés automatiquement, puis rejoue le mode
exercice par la CLI sur Ubuntu, Windows et Kali. L'artefact `formation-paquets` contient les
paquets et leurs clés : ce sont des exercices d'entraînement, publics par construction.

## Sujets d'examen : une variante par candidat (EF-72)

Chaque scénario décrit, dans sa section `variantes`, ce qui peut changer d'un candidat à
l'autre sans changer la grille (mêmes questions, mêmes blocs, mêmes points) :

- **noms** : compte Windows, fichiers, fournisseur, montants, adresse de l'attaquant, URL de
  téléchargement... remplacés partout à la fois (chemins, contenus, énoncé, clés de vérité) ;
- **sorts** : quels fichiers sont conservés, supprimés ou écrasés, avec au moins un fichier
  écrasé quand le scénario repose sur ce piège ;
- **dates** : toutes décalées ensemble de quelques jours et minutes (horodatages, journal
  Apache, EXIF, dates écrites dans les documents et dans l'énoncé) ;
- **contenus** : octets tirés d'une graine propre à la variante (empreintes toutes différentes) ;
- **classement** : les lettres de la question d'ordre sont redistribuées.

```
uv run python scripts/make_scenario.py secret ~/examen/secret.txt          # une fois, gardé par le formateur
uv run python scripts/make_scenario.py variante formation/scenarios/s2-poste-comptable /tmp/c001/sujet \
    --secret ~/examen/secret.txt --candidat C-2026-001
uv run --with pillow --no-project python scripts/make_scenario.py contenus /tmp/c001/sujet /tmp/c001
sudo python3 scripts/make_scenario.py image /tmp/c001/sujet /tmp/c001
uv run python scripts/corrige_scenario.py /tmp/c001/sujet /tmp/c001          # la variante doit se résoudre
uv run python scripts/make_scenario.py paquet /tmp/c001/sujet /tmp/c001 --examen C-2026-001 --duree-min 480
```

La graine d'un candidat est dérivée du secret (HMAC-SHA256 du scénario et de l'identifiant du
candidat) : avec le secret, le formateur régénère n'importe quel sujet ; sans lui, personne ne
peut prédire le sien. Le paquet porte l'identifiant du candidat et la durée, authentifiés comme
les questions ; `/tmp/c001/sujet/` contient la variante en clair et ne sort pas de chez le
formateur. Un sujet d'examen ne se passe pas en mode exercice, et inversement.

## Session d'examen et rendu signé (EF-73, EF-74)

Sur le poste du candidat (Kali hors ligne, ARGUS DF installé et initialisé par lui) :

```
argus-df examen commencer <sujet>          # affiche le CODE DE DÉBUT, à transmettre au surveillant
argus-df examen etat <sujet>               # temps écoulé et restant
argus-df examen terminer <sujet> constatations.json --vers rendu/ \
    --rapport CASE-...-R001.pdf --rapport CASE-...-R001.json --rapport CASE-...-R001.sig.json
                                           # affiche le CODE DE FIN, à transmettre tout de suite
```

- **Ouverture.** Une seule par sujet. Le journal d'audit reçoit le candidat, le sujet, la durée
  et la clé publique de l'installation ; l'heure de cette entrée est le début de l'épreuve.
- **Rendu.** Les constatations (même forme que les réponses d'exercice), le rapport et ses
  pièces, et l'export complet du journal d'audit. Le manifeste `rendu.json` donne l'empreinte de
  chaque fichier, le début, la fin, la tête du journal ; `sceau.json` le signe avec la clé de
  l'installation (Ed25519, celle qui signe déjà les rapports). Un rendu après l'heure limite est
  scellé quand même, marqué hors délai.
- **Les deux codes** sont l'ancrage : le surveillant note l'heure à laquelle il les reçoit. Le code
  de début est l'empreinte de l'entrée d'ouverture (il engage tout le journal jusque-là), le code
  de fin celle du sceau (il engage tout le rendu).

Chez l'examinateur :

```
argus-df examen verifier rendu/ <sujet> --code-debut ... --code-fin ... --recu-debut 2026-...Z --recu-fin 2026-...Z
argus-df examen corriger rendu/ <sujet> (mêmes options) [--notes notes.json] [--vers correction.json]
```

`verifier` contrôle la signature, chaque empreinte, l'absence de fichier ajouté, la chaîne
complète du journal exporté (de la première entrée à la tête scellée), l'entrée d'ouverture
(sujet, candidat, clé, durée), l'ordre des horaires, la durée, puis les codes et heures de
réception à 15 minutes près (`--tolerance-min`). `corriger` refuse un rendu non conforme.

**Un rendu hostile.** Le candidat maîtrise chaque octet de son rendu et garde sa clé : il peut y
signer n'importe quoi. Rien n'y est donc tenu pour bien formé. Les noms de fichiers scellés sont
limités à ceux qu'écrit `terminer` (un nom comme `//serveur/partage/x` ouvrirait, sous Windows, une
connexion depuis le poste de l'examinateur) ; les liens sont refusés ; le JSON est lu strictement
(ni clé en double, ni valeur spéciale, 64 Mio au plus) ; les textes du candidat s'affichent sans
jamais être interprétés. Un test remplace tour à tour chaque champ par des valeurs inattendues,
signe de nouveau et exige un refus motivé, jamais un plantage.

**Ce que cela prouve.** Rien ne peut changer après l'envoi du code de fin : un candidat qui
modifierait ses constatations et signerait de nouveau avec sa propre clé produirait un rendu
cohérent, mais dont le code de fin n'est pas celui que le surveillant a reçu. **Ce que cela ne
prouve pas.** Les heures viennent de l'horloge du poste, et le journal entre les deux codes est
celui qu'il a écrit : il témoigne du travail déclaré, pas de l'absence d'aide extérieure, qui
relève de la surveillance. L'état du réseau relevé à l'ouverture et au scellement (route par
défaut présente ou non, sans aucun envoi) n'est qu'un indice, signalé à l'examinateur.

La CI (jobs « Formation, variantes et examen ») tire à chaque modification un secret neuf, en
dérive 20 variantes (7, 7 et 6 par scénario), construit leurs images, exige que le corrigé de
référence obtienne tous les points notés automatiquement sur chacune, puis passe l'examen par la
CLI sous Ubuntu, Windows et Kali ([scripts/examen_bout_en_bout.py](../scripts/examen_bout_en_bout.py)) :
20 rendus vérifiés et corrigés juste, et sur une variante par scénario, les fraudes qui doivent
être détectées (session rouverte, constatations modifiées, journal retouché, fichier ajouté,
rendu re-signé, nom de fichier qui sort du rendu, rendu présenté pour le sujet d'un autre
candidat, heure de fin contredite par le surveillant, mauvaise clé), puis les feuilles de notes et
le bilan de promotion. Le secret n'est jamais publié ; les sujets d'essai et leurs clés
(artefacts `formation-examens-*`) ne servent à aucun examen réel.

## Espace du correcteur (EF-76)

```
argus-df examen grille    rendu/ <sujet> --vers notes.json               # feuille de notes vierge
argus-df examen corriger  rendu/ <sujet> (codes, heures) --notes notes.json --vers corrections/C-001.json
argus-df examen promotion corrections/ [--vers bilan.json] [--csv bilan.csv]
```

- **Feuille de notes.** Les critères de [grille-rapport.md](grille-rapport.md), un par un : 0, 0.5 ou
  1, motif obligatoire pour tout point retiré. Elle porte l'empreinte du rendu et ne s'applique à
  aucun autre. Les motifs figurent dans le document de correction.
- **Bilan de promotion.** Durées, taux de réussite par question, nombre d'admis selon le seuil. Il
  décrit et ne recommande aucun seuil ; aucun signal sous cinq copies notées.
- **Pas d'interface graphique** : tout passe par la ligne de commande et des fichiers JSON et CSV.

## Limites de cette version

- **Sujets publics, variantes connues dans leur forme.** Les trois scénarios de base servent à
  l'entraînement : leurs réponses se déduisent du dépôt. Les variantes changent les réponses,
  pas la nature des questions, et les listes de noms possibles sont dans le dépôt : un
  candidat sait quoi chercher, pas ce qu'il trouvera. Pour un examen réel, il faudra des
  scénarios d'examen gardés hors du dépôt public.
- **Toutes les questions ne varient pas.** Le système de fichiers, le secteur de début de
  partition et le numéro d'entrée MFT restent les mêmes d'une variante à l'autre ; la CI
  affiche, pour chaque question, le nombre de réponses distinctes obtenues.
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
