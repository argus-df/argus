# Formation ARGUS DF : référentiel et scénarios d'exercice

Étape 1 de la formation certifiante (cahier des charges, section 8.5) : un référentiel de
compétences et trois scénarios d'exercice, faisables avec ARGUS DF, à faire relire par un
expert forensic.

| Pièce | Rôle |
| --- | --- |
| [referentiel.md](referentiel.md) | six blocs de compétences, niveaux, règle de réussite |
| [grille-rapport.md](grille-rapport.md) | notation humaine du rapport (C5) et des questions ouvertes (C6) |
| [scenarios/](scenarios/) | trois exercices : `scenario.json` (disque, fichiers, questions) et `enonce.md` (ce que reçoit le candidat) |
| [relecture-expert.md](relecture-expert.md) | ce qu'on demande à l'expert, et le suivi de ses remarques |

## Construire et corriger un scénario

Linux, droits root pour l'image (partitions et montages en boucle) :

```
uv run --with pillow --no-project python scripts/make_scenario.py contenus formation/scenarios/s1-cle-usb /tmp/s1
sudo python3 scripts/make_scenario.py image formation/scenarios/s1-cle-usb /tmp/s1
uv run python scripts/corrige_scenario.py formation/scenarios/s1-cle-usb /tmp/s1
```

- `/tmp/s1/remise/` : ce que reçoit le candidat (image RAW ou E01).
- `/tmp/s1/verite-terrain.json` : les réponses attendues. **Ne jamais la remettre au candidat.**
- `/tmp/s1/corrige/` : réponses du corrigé de référence, leur note, le rapport signé.

Une réponse de candidat se note avec `argus.formation.notation.noter(scenario, verite,
reponses)`. La commande dédiée viendra avec le mode exercice (étape 2, EF-71 et EF-75).

La CI (job « Formation, scénarios d'exercice ») reconstruit les trois images à chaque
modification et échoue si le corrigé de référence n'obtient pas tous les points notés
automatiquement.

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
