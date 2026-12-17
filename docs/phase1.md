# Phase 1 — Socle

**Résultat : critère de passage atteint le 5 décembre 2026.** Le scénario
« enregistrer, vérifier et auditer une preuve » passe par la CLI, en
intégration continue, sous Windows et Ubuntu : 133 tests sur 133 sur chaque
système, E01 de référence compris.
Exécution : <https://github.com/zedexfasho/argus/actions/runs/47546572167>.

## Ce qui existe

| Brique | Contenu | Exigences couvertes |
| --- | --- | --- |
| Comptes | Mots de passe Argon2id (12 caractères minimum), sessions de 8 h, désactivation qui ferme les sessions | 4.1, 4.2 |
| Habilitations | Niveaux L1 à L4 contrôlés dans le moteur ; affectation par dossier, datée et révocable ; l'administrateur n'accède jamais aux preuves | 4.2, EF-03 |
| Dossiers | Création, affectation, consultation ; clôture à double validation par une autre personne ; dossier clôturé en lecture seule | EF-01, EF-02 |
| Preuves | RAW et E01, SHA-256 et SHA-512 en un passage, empreintes MD5/SHA-1 de l'E01 relevées, doublons refusés, vérification qui détecte une modification d'un seul octet et une disparition | EF-10, EF-11, EF-13 |
| Journal | Chaînage SHA-256, refus et échecs journalisés, sceaux Ed25519 exportables qui détectent une troncature | 4.3, 4.4 |
| CLI | `init`, `login`, `logout`, `whoami`, `user`, `case`, `evidence`, `audit`, sortie `--json`, codes de sortie distincts (3 refus, 5 intégrité) | EF-60 |

## Ce que les tests démontrent

- **Matrice des permissions** : 14 actions × 6 profils (anonyme, admin, L1, L2,
  L3, non affecté). Chaque refus est effectif et laisse une entrée « refuse »
  dans le journal.
- **Un dossier inconnu et un dossier non autorisé donnent le même message** :
  ARGUS ne révèle pas l'existence d'un dossier.
- **Journal** : modification d'une entrée, recalcul frauduleux de son hash,
  suppression au milieu, troncature (détectée seulement avec un sceau exporté),
  sceau falsifié, sceau signé par une autre clé : tout est détecté.
- **Le mot de passe n'apparaît jamais dans le journal**, même après un échec de connexion.

## Défaut trouvé et corrigé

La vérification d'un sceau comparait l'empreinte stockée dans l'entrée scellée,
sans la recalculer. Modifier le texte d'une entrée sans toucher à son empreinte
laissait le sceau valide. Le contrôle recalcule désormais l'empreinte à partir
du contenu ; le test `test_stored_seal_is_checked` couvre ce cas.

## Limites connues

- **Mots de passe uniquement au clavier** : sous Windows, la saisie masquée lit
  la console, pas l'entrée standard. Un mode d'automatisation (`--password-stdin`)
  reste à ajouter.
- **Pas encore de migrations Alembic** : le schéma porte un numéro de version
  (`schema_version = 1`) ; Alembic sera branché avant le premier changement de schéma.
- **Pas de second facteur** : TOTP, souhaitable dans le cahier des charges, n'est pas fait.
- **Double validation limitée à la clôture** : aucune preuve ne peut être retirée,
  donc le retrait n'a pas encore de circuit.
- **Fichier de session lisible par le compte système** : quiconque utilise la
  même session Windows ou Linux réutilise la session ARGUS pendant 8 h.
- **Durée des tests** (1 à 3 min) : dominée par Argon2id, volontairement coûteux.
- La base et le journal sont sur le même poste : un administrateur de la machine
  peut tout effacer. Seul un sceau exporté hors du poste permet de le prouver.

## Utilisation

```
argus-df init --admin admin --nom "Administrateur"
argus-df login admin
argus-df user add fall --nom "Awa Fall" --niveau 2
argus-df case create CASE-2026-001 --titre "Fraude bancaire" --reference "Réquisition 42/2026"
argus-df case assign CASE-2026-001 fall --jusqu-au 2027-06-30
argus-df logout
argus-df login fall
argus-df evidence add CASE-2026-001 disque01.E01 --scelle S-014 --saisi-par "OPJ Diallo" --saisi-le 2026-11-30
argus-df evidence verify CASE-2026-001
argus-df audit verify
```
