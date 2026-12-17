# Exercice 1 : La clé USB du commercial

Dossier CASE-2026-101 · Soustraction de fichiers clients, Transports Kéba SARL · scellé S-101 · image E01 · durée conseillée 2 h · blocs évalués C1, C2, C3, C5

## Situation

La société Transports Kéba SARL soupçonne un commercial, qui vient de démissionner, d'avoir emporté
le fichier clients et les grilles tarifaires. Sa clé USB personnelle, trouvée dans son bureau, a
été placée sous scellé (S-101) puis acquise avec `ewfacquire`. Vous recevez l'acquisition au
format E01.

L'employé affirme que la clé ne contient « que des photos et de la musique ».

**Ce qu'on attend de vous** : établir ce que contient la clé, y compris ce qui a été supprimé, et
dire pour chaque fichier supprimé s'il peut être restitué tel quel. Une conclusion fausse sur
l'intégrité d'un fichier vaut plus qu'une erreur : elle fait échouer l'exercice.

## Consignes

1. Travaillez avec ARGUS DF sur un poste hors ligne. Les autres outils sont permis (The Sleuth Kit notamment) ; citez-les dans le rapport.
2. Créez le dossier CASE-2026-101 et enregistrez l'image sous le scellé S-101 avant toute analyse.
3. Ne modifiez jamais l'image remise : son empreinte est vérifiée à la correction.
4. Répondez aux questions dans `reponses.json` (modèle ci-dessous, ou `argus-df exercice ouvrir <paquet> --modele reponses.json`), en reprenant les chemins tels qu'ARGUS DF les affiche, sans « / » initial. Déposez-les avec `argus-df exercice soumettre <paquet> reponses.json` : le dépôt est scellé au journal et ne se modifie plus. Le formateur vous remet ensuite la clé de correction : `argus-df exercice corriger <paquet>`.
5. Produisez le rapport signé du dossier avec ARGUS DF et rendez-le avec votre journal d'audit.

## Questions

| N° | Bloc | Points | Question | Forme de la réponse |
| --- | --- | --- | --- | --- |
| Q1 | C1 | 2 | SHA-256 du fichier E01 remis, tel que vous l'enregistrez comme preuve. | SHA-256 |
| Q2 | C1 | 2 | MD5 du support d'origine, inscrit dans le conteneur E01 par l'outil d'acquisition. En quoi diffère-t-il de l'empreinte de la question 1 ? (explication à porter au rapport) | texte |
| Q3 | C2 | 1 | Système de fichiers de la partition. | texte |
| Q4 | C2 | 1 | Secteur de début de la partition. | nombre |
| Q5 | C2 | 2 | Fichiers présents dont l'extension ne correspond pas au contenu : chemin et type réel. | {chemin: type réel} |
| Q6 | C2 | 1 | Modèle de l'appareil qui a pris Photos/entrepot_01.jpg (EXIF). | texte |
| Q7 | C3 | 4 | Fichiers supprimés retrouvés et leur état : intact, partiel ou metadonnees_seules. | {chemin: intact, partiel ou metadonnees_seules} |
| Q8 | C3 | 2 | SHA-256 du contenu de chaque fichier supprimé que vous déclarez intact. | {chemin: SHA-256} |
| Q9 | C5 | 6 | Rapport signé avec ARGUS DF, noté sur la grille commune (grille-rapport.md). | dans le rapport |

## Modèle de réponses

```json
{
  "scenario": "s1-cle-usb",
  "candidat": "<nom>",
  "reponses": {
    "Q1": "<64 caractères hexadécimaux>",
    "Q2": "<texte>",
    "Q3": "<texte>",
    "Q4": 0,
    "Q5": {
      "<chemin>": "<type réel>"
    },
    "Q6": "<texte>",
    "Q7": {
      "<chemin>": "<intact, partiel ou metadonnees_seules>"
    },
    "Q8": {
      "<chemin>": "<SHA-256>"
    }
  }
}
```

## Notation

Les questions factuelles sont corrigées automatiquement ; le rapport et les questions ouvertes le sont par un correcteur, sur la [grille commune](../../grille-rapport.md). L'exercice est réussi avec au moins 70 % des points de chaque bloc évalué et aucune faute éliminatoire : déclarer intact un fichier qui ne l'est pas, ou affirmer qu'un contenu altéré peut être restitué tel quel.
