# Exercice 2 : Le poste du comptable

Dossier CASE-2026-102 · Fausses factures, Coopérative Ker Yaay · scellé S-102 · image RAW · durée conseillée 4 h · blocs évalués C2, C3, C4, C5, C6

## Situation

Le conseil d'administration de la Coopérative Ker Yaay a découvert un virement de 9 800 000 FCFA
vers un fournisseur inconnu, Delta Services Conseil. Le disque du poste du comptable a été saisi
(scellé S-102) et copié bit à bit. Vous recevez l'image brute (RAW).

Le comptable affirme avoir reçu la facture F-2026-033 par courrier, l'avoir seulement saisie, et
n'avoir jamais créé de fournisseur.

**Ce qu'on attend de vous** : reconstituer la chronologie des faits autour de cette facture, avec
ce que les traces établissent, et ce qu'elles n'établissent pas. Un horodatage dit quand un
fichier a changé, pas qui l'a changé : votre rapport doit tenir cette distinction.

## Consignes

1. Travaillez avec ARGUS DF sur un poste hors ligne. Les autres outils sont permis (The Sleuth Kit notamment) ; citez-les dans le rapport.
2. Créez le dossier CASE-2026-102 et enregistrez l'image sous le scellé S-102 avant toute analyse.
3. Ne modifiez jamais l'image remise : son empreinte est vérifiée à la correction.
4. Répondez aux questions dans `reponses.json` (modèle ci-dessous, ou `argus-df exercice ouvrir <paquet> --modele reponses.json`), en reprenant les chemins tels qu'ARGUS DF les affiche, sans « / » initial. Déposez-les avec `argus-df exercice soumettre <paquet> reponses.json` : le dépôt est scellé au journal et ne se modifie plus. Le formateur vous remet ensuite la clé de correction : `argus-df exercice corriger <paquet>`.
5. Produisez le rapport signé du dossier avec ARGUS DF et rendez-le avec votre journal d'audit.

## Questions

| N° | Bloc | Points | Question | Forme de la réponse |
| --- | --- | --- | --- | --- |
| Q1 | C2 | 1 | Nom du compte Windows dont le profil contient les documents comptables. | texte |
| Q2 | C2 | 2 | Adresse (HostUrl) d'où modele_facture.docx a été téléchargé, d'après son flux Zone.Identifier. | texte |
| Q3 | C3 | 2 | Chemin d'origine du document placé dans la corbeille. | texte |
| Q4 | C3 | 2 | Date et heure de sa mise à la corbeille, en UTC. | date ISO 8601 en UTC |
| Q5 | C3 | 4 | Fichiers supprimés du dossier Comptabilite et leur état : intact, partiel ou metadonnees_seules. | {chemin: intact, partiel ou metadonnees_seules} |
| Q6 | C4 | 2 | Date et heure de dernière modification de factures/F-2026-033.pdf, en UTC. | date ISO 8601 en UTC |
| Q7 | C4 | 3 | Classez du plus ancien au plus récent : A modification de releve_banque_mars.pdf ; B modification de F-2026-033.pdf ; C modification de virements_avril.csv ; D mise à la corbeille de fournisseurs_fictifs.docx. | liste de lettres |
| Q8 | C6 | 2 | Numéro d'entrée MFT de factures/F-2026-033.pdf. Confirmez-le avec istat de The Sleuth Kit et joignez la commande au rapport. | nombre |
| Q9 | C5 | 6 | Rapport signé avec ARGUS DF : chronologie des faits, avec ce qui est établi et ce qui ne l'est pas. Noté sur la grille commune (grille-rapport.md). | dans le rapport |
| Q10 | C6 | 3 | Le comptable affirme n'avoir jamais ouvert F-2026-033.pdf. Que permettent d'en dire, et de ne pas en dire, les horodatages disponibles ? | dans le rapport |

## Modèle de réponses

```json
{
  "scenario": "s2-poste-comptable",
  "candidat": "<nom>",
  "reponses": {
    "Q1": "<texte>",
    "Q2": "<texte>",
    "Q3": "<texte>",
    "Q4": "AAAA-MM-JJTHH:MM:SSZ",
    "Q5": {
      "<chemin>": "<intact, partiel ou metadonnees_seules>"
    },
    "Q6": "AAAA-MM-JJTHH:MM:SSZ",
    "Q7": [
      "<lettre>",
      "..."
    ],
    "Q8": 0
  }
}
```

## Notation

Les questions factuelles sont corrigées automatiquement ; le rapport et les questions ouvertes le sont par un correcteur, sur la [grille commune](../../grille-rapport.md). L'exercice est réussi avec au moins 70 % des points de chaque bloc évalué et aucune faute éliminatoire : déclarer intact un fichier qui ne l'est pas, ou affirmer qu'un contenu altéré peut être restitué tel quel.
