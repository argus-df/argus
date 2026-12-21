# Examen pilote : dossier d'organisation

**Version 0.2 du 21 décembre 2026. Le pilote n'a pas eu lieu** : ce dossier le prépare (cahier des
charges, section 8.5, étape 4). Critère de passage : durée et seuils ajustés sur les résultats de
5 à 10 candidats.

Le pilote éprouve **l'examen**, pas les candidats. Il ne délivre ni certification ni attestation, et
les candidats le savent avant de s'inscrire.

## 1. À décider avant de commencer

| Décision | Proposition | Décidé |
| --- | --- | --- |
| Scénario | Exercice 2, le poste du comptable (niveau 2) : il évalue cinq blocs sur six | |
| Durée | 480 minutes, **rapport compris** (voir ci-dessous) | **Oui, le 21 décembre 2026 : 8 h tout compris** |
| Seuil | 70 % de chaque bloc, aucune faute éliminatoire | |
| Candidats | 5 à 10, de niveaux variés : si tous sont experts, le pilote n'apprend rien sur le seuil | |
| Surveillance | une personne présente, ou en visioconférence avec partage d'écran | |
| Correcteur | une personne qui n'a pas formé les candidats ; un second correcteur relit les rapports proches du seuil | |

**Durée.** Le cahier des charges propose 8 heures d'analyse puis 24 heures pour le rapport. ARGUS DF
ne gère aujourd'hui qu'une durée, et scelle constatations et rapport ensemble. Le pilote se passe
donc en une seule épreuve ; séparer les deux temps demanderait un second scellement. **Décision
du 21 décembre 2026 : 8 heures tout compris**, analyse et rapport, soit `--duree-min 480`.

**Relecture.** L'étape 1 (relecture du référentiel et des scénarios par un expert forensic) est
toujours ouverte. Faire le pilote avant elle est possible, mais une erreur de sujet ne serait alors
découverte que par les candidats.

**Données personnelles.** Le rendu contient tout le journal d'audit du poste du candidat. Donner à
chacun un identifiant neutre (`C-2026-001`), garder la correspondance avec les noms à part, dire à
quoi servent les rendus et quand ils seront détruits. Vérifier les obligations applicables auprès de
l'autorité compétente (au Sénégal, la Commission de protection des données personnelles).

## 2. Préparer les sujets (une semaine avant)

Sur un poste Linux du formateur, droits root pour les images. Le secret se tire une fois et ne
quitte pas ce poste : qui le possède connaît tous les sujets.

```
uv run python scripts/make_scenario.py secret ~/pilote/secret.txt
S=s2-poste-comptable
for C in C-2026-001 C-2026-002 C-2026-003; do
  V=~/pilote/$C ; mkdir -p "$V"
  uv run python scripts/make_scenario.py variante formation/scenarios/$S "$V/sujet" --secret ~/pilote/secret.txt --candidat $C &&
  uv run --with pillow --no-project python scripts/make_scenario.py contenus "$V/sujet" "$V" &&
  sudo python3 scripts/make_scenario.py image "$V/sujet" "$V" &&
  uv run python scripts/corrige_scenario.py "$V/sujet" "$V" &&
  uv run python scripts/make_scenario.py paquet "$V/sujet" "$V" --examen $C --duree-min 480 || { echo "ÉCHEC $C" ; break ; }
done
```

- `corrige_scenario.py` doit afficher « Corrigé conforme » pour **chaque** candidat : sinon le sujet
  n'est pas faisable, il ne se distribue pas.
- **Le candidat reçoit `paquet/`, et rien d'autre.** Tout le reste du dossier contient les réponses.
- Préparer deux sujets de réserve (`C-2026-901`, `C-2026-902`) : une session ne s'ouvre qu'une fois.

**Répétition générale.** Une personne de l'équipe passe tout le parcours sur un poste identique à
celui des candidats, du code de début au bilan, avec un sujet de réserve.

## 3. Poste du candidat (la veille)

1. Kali Linux à jour, ARGUS DF installé ([docs/kali.md](../docs/kali.md)), horloge à l'heure.
2. `argus-df init` par le candidat lui-même : la clé qui signera son rendu est la sienne. Il note ses
   deux phrases de passe ; **personne ne peut les retrouver pour lui**.
3. Un exercice d'entraînement complet (exercice 1) : le jour de l'épreuve ne sert pas à découvrir
   l'outil.
4. Réseau coupé pendant l'épreuve, sauf le moyen convenu pour parler au surveillant.

## 4. Fiche du surveillant (le jour même)

Une ligne par candidat. Les heures sont celles de **la montre du surveillant, en UTC** (heure du
Sénégal), et non celles que le candidat annonce : c'est ce qui rend ses horaires vérifiables.

| Candidat | Code de début | Reçu à | Code de fin | Reçu à | Incidents |
| --- | --- | --- | --- | --- | --- |
| C-2026-001 | | | | | |

- Le code de début se transmet dès l'ouverture, le code de fin **dès le scellement**, avant toute
  remise de fichier. Les relire à voix haute : 5 groupes de 4 caractères, de 0 à 9 et de A à F.
- Un code reçu ne se remplace pas. Un candidat qui en annonce un second a scellé autre chose : le
  noter, garder les deux.
- Ensuite seulement, le candidat remet le dossier `rendu/` entier.

| Incident | Conduite |
| --- | --- |
| Le poste redémarre | La session continue, l'heure de début est dans le journal. Noter l'heure et la durée de l'arrêt. |
| Le poste est perdu | Sujet de réserve sur un autre poste, nouvelle session. L'ancien sujet est annulé. |
| Phrase de passe oubliée | Le rendu ne peut pas être scellé. Prendre les fichiers tels quels, noter l'heure : copie non certifiable, utile au pilote. |
| Délai dépassé | Le rendu se scelle quand même, marqué hors délai, et `examen corriger` le refuse. Sa durée réelle compte pour le calibrage : la relever à la main. |
| Session ouverte par erreur | Elle ne se rouvre pas : sujet de réserve. |

## 5. Consignes au candidat (à lui remettre)

1. Contrôlez l'horloge du poste, puis ouvrez la session : `argus-df examen commencer <sujet>`.
   Donnez le **code de début** au surveillant.
2. Travaillez avec ARGUS DF et les outils de votre choix installés sur le poste. Le temps restant :
   `argus-df examen etat <sujet>`.
3. Répondez dans un fichier JSON de la forme indiquée par l'énoncé. Une question laissée vide vaut
   zéro ; **un fichier déclaré « intact » alors qu'il ne l'est pas élimine**. En cas de doute,
   déclarez ce que vous pouvez prouver.
4. Le rapport répond aux questions ouvertes. Il est noté sur la grille publique
   ([grille-rapport.md](grille-rapport.md)) : lisez-la avant l'épreuve.
5. Gardez quinze minutes pour sceller : `argus-df examen terminer <sujet> constatations.json --vers
   rendu/ --rapport <PDF> --rapport <JSON> --rapport <signature>`. Donnez aussitôt le **code de fin**.
6. Ne modifiez plus rien dans `rendu/` : tout changement se voit. Remettez le dossier entier.

## 6. Corriger

Pour chaque candidat, avec les codes et heures de la fiche du surveillant :

```
argus-df examen verifier rendu/ <sujet> --code-debut ... --code-fin ... --recu-debut ...Z --recu-fin ...Z
argus-df examen grille   rendu/ <sujet> --vers notes/C-2026-001.json     # feuille vierge, à remplir
argus-df examen corriger rendu/ <sujet> (mêmes codes et heures) \
    --notes notes/C-2026-001.json --vers corrections/C-2026-001.json
argus-df examen promotion corrections/ --vers bilan.json --csv bilan.csv
```

- **La feuille de notes** porte l'empreinte du rendu : elle ne s'applique à aucun autre. Chaque
  critère reçoit 0, 0.5 ou 1 ; tout point retiré est motivé, et le motif va au candidat.
- **Un rendu refusé** par `verifier` n'est pas forcément une fraude (fichier abîmé pendant la copie,
  par exemple). Redemander le dossier d'origine : le code de fin dira si c'est bien celui qui a été
  scellé.
- **Le rendu est un fichier reçu d'un tiers.** ARGUS DF n'en exécute rien et n'ouvre que les fichiers
  attendus, mais le PDF s'ouvre avec la prudence habituelle.

## 7. Calibrer

`examen promotion` donne les durées, le taux de réussite de chaque question et le nombre d'admis à
50, 60, 70, 80 et 90 % par bloc. Les règles sont **fixées ici, avant de voir les résultats** ; ce sont
des propositions, à valider à la section 1.

| Constat | Suite |
| --- | --- |
| Plus d'un quart des candidats au-delà de 90 % du temps | allonger la durée, ou retirer une question |
| Personne au-delà de 60 % du temps | raccourcir la durée |
| Question réussie par personne | la relire d'abord : énoncé ambigu ou vérité terrain trop stricte, avant d'y voir une difficulté |
| Réponses souvent « illisibles » | la forme attendue est mal expliquée : corriger l'énoncé |
| Question réussie par tous | la garder si elle vérifie un geste indispensable, sinon la durcir |
| Candidat que le correcteur juge compétent, mais refusé (ou l'inverse) | comprendre pourquoi avant de toucher au seuil : c'est le cas le plus instructif |

**Ce que 5 à 10 candidats permettent.** Trouver les erreurs de sujet et un mauvais ordre de grandeur
de durée. **Ce qu'ils ne permettent pas.** Démontrer qu'un seuil de 70 % sépare les compétents des
autres : il faudrait davantage de candidats et un jugement d'experts sur le candidat tout juste
compétent. Le seuil retenu après le pilote reste une décision argumentée, pas une mesure.

## 8. Questionnaire au candidat (cinq minutes, après l'épreuve)

1. Avez-vous manqué de temps ? À quel moment ?
2. Quelle question était ambiguë ? Comment l'avez-vous comprise ?
3. Avez-vous été bloqué par l'outil plutôt que par l'enquête ? Où ?
4. Qu'avez-vous su faire que l'examen n'a pas demandé ?
5. Votre expérience : années de pratique, outils habituels.

## 9. Compte rendu du pilote (à remplir)

| Point | Avant | Après | Raison |
| --- | --- | --- | --- |
| Durée | 480 min, rapport compris (décidé) | | |
| Seuil par bloc | 70 % (proposition) | | |
| Questions modifiées | | | |
