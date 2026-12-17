# Exercice 3 : Le serveur web compromis

Dossier CASE-2026-103 · Intrusion et fuite de données, site de la Mutuelle Jàmm · scellé S-103 · image RAW · durée conseillée 6 h · blocs évalués C1, C2, C3, C4, C5, C6

## Situation

Le site de la Mutuelle Jàmm a été défiguré dans la nuit du 13 au 14 mai 2026. L'hébergeur a
arrêté le serveur, et son disque système a été copié bit à bit (scellé S-103). Vous recevez
l'image brute (RAW) de la partition Linux du serveur.

Les adhérents s'inquiètent : leurs données ont-elles quitté le serveur ?

**Ce qu'on attend de vous** : établir par où l'attaquant est entré, ce qu'il a fait, et quelles
données ont pu sortir. Une partie des traces a été supprimée : dites ce que vous pouvez restituer,
par quelle méthode, et avec quelle confiance. La porte dérobée de l'exercice est simulée et
n'exécute rien.

## Consignes

1. Travaillez avec ARGUS DF sur un poste hors ligne. Les autres outils sont permis (The Sleuth Kit notamment) ; citez-les dans le rapport.
2. Créez le dossier CASE-2026-103 et enregistrez l'image sous le scellé S-103 avant toute analyse.
3. Ne modifiez jamais l'image remise : son empreinte est vérifiée à la correction.
4. Répondez aux questions dans `reponses.json` (modèle ci-dessous, ou `argus-df exercice ouvrir <paquet> --modele reponses.json`), en reprenant les chemins tels qu'ARGUS DF les affiche, sans « / » initial. Déposez-les avec `argus-df exercice soumettre <paquet> reponses.json` : le dépôt est scellé au journal et ne se modifie plus. Le formateur vous remet ensuite la clé de correction : `argus-df exercice corriger <paquet>`.
5. Produisez le rapport signé du dossier avec ARGUS DF et rendez-le avec votre journal d'audit.

## Questions

| N° | Bloc | Points | Question | Forme de la réponse |
| --- | --- | --- | --- | --- |
| Q1 | C1 | 2 | SHA-256 de l'image remise, vérifié avant toute analyse. | SHA-256 |
| Q2 | C2 | 1 | Système de fichiers de la partition. | texte |
| Q3 | C2 | 2 | Fichiers présents dont l'extension ne correspond pas au contenu : chemin et type réel. | {chemin: type réel} |
| Q4 | C4 | 2 | Adresse IP qui a utilisé la porte dérobée, d'après le journal Apache. | texte |
| Q5 | C4 | 2 | Date et heure de dernière modification de la porte dérobée, en UTC. | date ISO 8601 en UTC |
| Q6 | C4 | 2 | Commande qui a envoyé les données hors du serveur, telle qu'elle a été tapée. | texte |
| Q7 | C3 | 2 | État de tmp/.cache/sauvegarde_clients.zip d'après les métadonnées du système de fichiers. | intact ou partiel ou metadonnees_seules ou non_liste |
| Q8 | C3 | 3 | SHA-256 de l'archive sauvegarde_clients.zip retrouvée par carving. | SHA-256 |
| Q9 | C3 | 2 | Fichiers contenus dans cette archive. | liste |
| Q10 | C3 | 2 | La capture d'écran supprimée (uploads/capture_ecran.png) peut-elle être restituée intacte ? | oui ou non |
| Q11 | C5 | 6 | Rapport signé avec ARGUS DF : déroulé de l'intrusion, données exposées, limites. Noté sur la grille commune (grille-rapport.md). | dans le rapport |
| Q12 | C6 | 3 | Confirmez avec blkls et icat de The Sleuth Kit que l'archive retrouvée occupait des blocs libres, et expliquez pourquoi l'inode ne permet plus de la relire. | dans le rapport |

## Modèle de réponses

```json
{
  "scenario": "s3-serveur-web",
  "candidat": "<nom>",
  "reponses": {
    "Q1": "<64 caractères hexadécimaux>",
    "Q2": "<texte>",
    "Q3": {
      "<chemin>": "<type réel>"
    },
    "Q4": "<texte>",
    "Q5": "AAAA-MM-JJTHH:MM:SSZ",
    "Q6": "<texte>",
    "Q7": "<intact | partiel | metadonnees_seules | non_liste>",
    "Q8": "<64 caractères hexadécimaux>",
    "Q9": [
      "<élément>",
      "..."
    ],
    "Q10": "<oui | non>"
  }
}
```

## Notation

Les questions factuelles sont corrigées automatiquement ; le rapport et les questions ouvertes le sont par un correcteur, sur la [grille commune](../../grille-rapport.md). L'exercice est réussi avec au moins 70 % des points de chaque bloc évalué et aucune faute éliminatoire : déclarer intact un fichier qui ne l'est pas, ou affirmer qu'un contenu altéré peut être restitué tel quel.
