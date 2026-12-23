# Habilitation liée à la certification

Troisième garde-fou des modules sensibles (voir [feuille-de-route.md](feuille-de-route.md)), après le
**mandat obligatoire** et la **double validation** livrés au module 2. Le niveau (L1–L4) dit ce qu'une
personne a le droit de faire ; l'habilitation dit en plus qu'elle est **certifiée** pour un **domaine**
d'actes sensibles. Sans habilitation active pour le domaine, l'acte est refusé, quel que soit le niveau.

Un seul domaine est câblé aujourd'hui, « acquisition ». Les modules 3 (déchiffrement) et 4 (mots de passe)
brancheront les leurs sans changer ce mécanisme.

## Ce que l'habilitation conditionne

Elle s'ajoute aux contrôles existants : niveau minimal, affectation active au dossier et, pour l'acquisition,
mandat. Pour le domaine « acquisition », elle est exigée sur :

- `acquisition request` — le **demandeur** ;
- `acquisition run` — la personne qui lance l'acquisition ;
- `acquisition approve` (c'est-à-dire `case approve` d'une demande d'acquisition) — l'**approbateur**.

La double validation implique donc deux experts **tous deux certifiés**. La simple consultation
(`acquisition list`, `acquisition show`) reste au niveau seul : elle n'exige pas d'habilitation.

## Gérée par l'administrateur

Trois commandes, réservées à l'administrateur (L4), chacune inscrite au journal d'audit :

```
argus-df habilitation grant <identifiant> <domaine> --certificat "<référence>" [--jusqu-au AAAA-MM-JJ]
argus-df habilitation revoke <identifiant> <domaine>
argus-df habilitation list [<identifiant>]
```

- **`--certificat`** est la **référence de l'attestation** (organisme, numéro, date). Elle est obligatoire :
  l'habilitation sans justificatif n'a pas de sens. ARGUS DF ne vérifie pas cette référence auprès d'une
  autorité ; il en garde la trace, datée et opposable.
- **`--jusqu-au`** fixe une échéance facultative (les certifications expirent) ; passé cette date, à la
  manière d'une affectation, l'habilitation n'est plus active. Une date déjà passée est refusée.
- `grant` refuse un **domaine inconnu**, un **compte désactivé**, un **administrateur** (il n'exécute pas
  d'actes sensibles) et un **doublon** actif pour le même domaine.
- `revoke` passe l'habilitation à l'état révoqué (elle reste visible dans `list`, comme trace). `list`
  affiche l'utilisateur, le domaine, l'attestation, l'échéance et l'état (active, expirée, révoquée).

## Où la règle est appliquée

La décision est prise dans le moteur d'autorisation, [core/authz.py](../src/argus/core/authz.py), « la seule
source de vérité sur qui peut faire quoi » — jamais dans la CLI ni dans l'interface. Un dictionnaire
`HABILITATION_DOMAINS` associe chaque action sensible à son domaine ; `has_active_habilitation` répond sur le
même modèle que `has_active_assignment` (ni révoquée, ni expirée). Le refus est explicite :

> Habilitation requise : aucune habilitation active pour « acquisition ». L'administrateur doit l'enregistrer
> (« habilitation grant »).

Le registre est une table `habilitations` (migration `0008`), par utilisateur et par domaine, portant la
référence de l'attestation, l'auteur, les dates d'octroi, d'échéance et de révocation.

## Honnêteté

Le code est ouvert. Comme les autres garde-fous, l'habilitation rend les actes **traçables et opposables** :
elle n'empêche pas une personne malveillante de retirer la vérification de sa propre copie. L'attestation
est ici une **référence libre**, non reliée à un registre ou à une autorité de certification réelle.
