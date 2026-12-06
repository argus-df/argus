# Phase 5 — Rapports signés

**Résultat :** l'expert établit en une commande le rapport d'un dossier. C'est un PDF accompagné de ses données en JSON, signé avec la clé de l'installation et inscrit au journal d'audit. N'importe quel opérateur peut ensuite le vérifier. Toute modification du PDF, du JSON ou du fichier de signature est détectée, de même qu'un rapport que cette installation n'a pas établi.

En intégration continue, 427 tests passent sur 427 sous Windows et sous Ubuntu, sans aucun test ignoré.
Exécution : <https://github.com/zedexfasho/argus/actions/runs/47604064293>.

## Ce qui existe

| Exigence | Contenu |
| --- | --- |
| EF-50 Rapport PDF | 1. Dossier : numéro, titre, service, référence, état, équipe affectée. 2. Preuves et empreintes : scellé, fichiers, format, taille, SHA-256, SHA-512, MD5 et SHA-1 inscrits dans l'E01, dates d'enregistrement et de vérification. 3. Outils et versions : ARGUS, The Sleuth Kit, pytsk3, libewf, Python, ReportLab, système. 4. Résultats : analyse (empreinte recalculée, partitions, extensions trompeuses, photos géolocalisées), récupération (fichiers supprimés avec état et motif, carving, corbeille Windows), chronologie (fuseaux, suppressions et mises à la corbeille). 5. Limites et erreurs de lecture. 6. Paramètres de reproduction. 7. Opérations du dossier, tirées du journal d'audit, avec l'état de la chaîne. |
| EF-51 Signature | Ed25519, avec la clé de l'installation (protégée par phrase de passe, créée à `argus init`). La signature porte sur le numéro du rapport, le dossier, les SHA-256 du PDF et du JSON, la date et le signataire. Ces empreintes et la signature sont inscrites au journal (action `report.generate`). |
| EF-52 Reproduction | Pour chaque étape : la commande exacte, l'empreinte de l'image, l'exécution de référence (analyse, récupération, chronologie), les versions d'ARGUS et de The Sleuth Kit, et les fuseaux. |
| EF-53 Export JSON | Le fichier `.json` contient toutes les données du rapport, au caractère près, dans un ordre stable. Sa provenance est le fichier de signature. Le CSV de la chronologie (phase 4) est accompagné de sa fiche `.provenance.json`. |

Commandes :

```
argus report generate <dossier> --vers <répertoire>    # L3 Expert forensic, demande la phrase de passe de la clé
argus report list <dossier> [--json]                   # L2 et plus, affecté au dossier
argus report verify <fichier> [--json]                 # L1 et plus ; code 5 si le rapport n'est pas conforme
```

`generate` écrit trois fichiers en lecture seule et n'écrase jamais rien : `<dossier>-R001.pdf`, `<dossier>-R001.json` et `<dossier>-R001.sig.json`. La numérotation est propre à chaque dossier. Un dossier clôturé peut toujours faire l'objet d'un rapport, car rédiger le rapport final après la clôture est l'usage.

## Ce que vérifie `report verify`

On peut lui donner n'importe lequel des trois fichiers. Il contrôle six points :

1. l'empreinte SHA-256 du PDF est celle qui a été signée ;
2. l'empreinte SHA-256 du JSON est celle qui a été signée ;
3. la signature Ed25519 est valide et faite avec la clé de cette installation ;
4. le rapport est enregistré dans la base, avec la même empreinte et la même signature ;
5. son établissement figure au journal d'audit ;
6. la chaîne du journal est intègre.

Les trois premiers contrôles ne demandent que les fichiers et la clé publique (`report.check_files`). Ils peuvent donc être faits sur un autre poste. Chaque vérification est journalisée : `ok` ou `discordance`.

## Ce que les tests démontrent

- **Contenu** : sur l'image FAT16, le JSON et le texte du PDF contiennent le dossier, l'empreinte de la preuve, le fichier supprimé `_ECRET.DOC` classé « intact » avec son SHA-256 exact, la chronologie, les étapes de reproduction et les opérations du journal. Sur le disque de référence MBR (CI), ils contiennent en plus les extensions trompeuses du corpus, le carving, la corbeille et les dates `$FILE_NAME`.
- **Falsifications** (9 cas) : un octet ajouté au PDF, une métadonnée du PDF modifiée, une valeur changée dans le JSON, un signataire changé, un fichier de signature illisible, un fichier de signature privé de ses empreintes, un PDF remplacé avec son empreinte réécrite dans la signature, un rapport re-signé avec une autre clé, un fichier manquant. Chacun est détecté et journalisé `discordance`.
- **Rendu déterministe** : les mêmes données donnent le même PDF, octet pour octet. Les polices sont embarquées (Bitstream Vera). Un caractère que la police ne sait pas dessiner est écrit `[U+XXXX]` dans le PDF, et le JSON garde le texte exact.
- **Habilitations** : la génération est refusée à l'administrateur, à l'opérateur L1, au technicien L2 (affecté ou non) et à l'anonyme. Aucun fichier n'est écrit et le refus est journalisé. La vérification est ouverte à tout compte à partir de L1. En CLI, un refus donne le code 3.
- **Échecs** : une mauvaise phrase de passe ou une destination déjà occupée n'écrivent rien, ne créent aucun rapport et sont journalisées `echec`.

## Limites connues

- **Signature d'installation** : la clé est celle de l'installation ARGUS, pas un certificat personnel de l'expert. Le signataire est attesté par son compte et par le journal, pas par une PKI. Le PDF ne contient pas de signature PAdES visible dans un lecteur PDF : la preuve d'intégrité est le fichier `.sig.json`, avec `argus report verify`.
- **Volume** : le rapport liste au plus 500 événements de suppression de la chronologie. La chronologie complète reste exportable en CSV (phase 4).
- **Polices** : les caractères hors Latin étendu (arabe, chinois, etc.) sont transcrits `[U+XXXX]` dans le PDF.
- **Format** : PDF seulement (EF-50). Le JSON joint sert d'export structuré.

## Ce qui reste

EF-61 (interface graphique PySide6) est indispensable selon le cahier des charges et n'est pas encore réalisée. Toutes les fonctions sont aujourd'hui accessibles par la CLI.
