# Publication sur PyPI

**État au 22 décembre 2026 : préparée, rien n'est publié.** Le nom `argus-df` était libre ce jour-là
sur PyPI, mais il n'est pas réservé : seule une première publication le prend.

## Ce qu'il faut savoir avant

- **Publier rend le code public**, même si le dépôt GitHub reste privé.
- **C'est définitif.** Un numéro de version publié ne se réutilise jamais, même après suppression.
- Le paquet contient `src/argus` et sa page de présentation (`packaging/pypi.md`). Les tests, les
  scénarios de formation, les corrigés et les docs n'y sont pas ; `scripts/verifier_paquet.py` le
  contrôle.

## Deux verrous

1. Le classifieur `Private :: Do Not Upload` de `pyproject.toml` : PyPI refuse un paquet qui le porte.
2. `verifier_paquet.py --publication` refuse un paquet sans licence, avec le verrou, ou dont la
   version n'est pas celle demandée.

## Marche à suivre

1. **Licence : fait.** Apache 2.0, choisie le 22 décembre 2026 (`LICENSE`, `NOTICE`, `pyproject.toml`).
   Compatible avec les dépendances, que pip installe séparément. Les archives PyInstaller, elles,
   embarquent Qt et libewf (LGPL) : y joindre les licences tierces avant de les distribuer au public.
2. **Anciennes commandes : fait.** `argus` et `argus-gui` sont retirées depuis le 22 décembre 2026 ; le
   contrôle du paquet refuse leur retour. Le module Python s'appelle toujours `argus`, comme celui
   d'un autre paquet PyPI : installer ARGUS DF dans son propre environnement (`uv tool install`).
3. **Fixer l'emplacement du dépôt** (compte actuel ou organisation `argus-df`) et le rendre public.
   PyPI lie la publication au propriétaire et au nom du dépôt.
4. **Sur GitHub**, *Settings → Environments* : créer `pypi`, avec un réviseur requis et la seule
   branche `main` autorisée. **À faire avant le premier lancement** : sinon GitHub crée
   l'environnement tout seul, sans protection. Sur un dépôt privé, ces protections dépendent de
   l'offre payante ; sur un dépôt public, elles sont gratuites.
5. **Sur PyPI** : créer le compte, activer la double authentification, puis
   *Publishing → Add a new pending publisher* : projet `argus-df`, propriétaire et dépôt GitHub,
   workflow `publier-pypi.yml`, environnement `pypi`. Aucun jeton à créer.
6. **Retirer le verrou** de `pyproject.toml`, pousser, attendre une CI verte.
7. **Lancer** *Actions → Publier sur PyPI → Run workflow* avec le numéro de version, puis approuver.

## Sécurité

- Aucun secret : l'identité OIDC du job est échangée contre un jeton de quelques minutes.
- Seul le job `publier` a `id-token: write`, et il n'exécute aucun code du dépôt.
- Lancement manuel, depuis `main` seulement. Actions épinglées par SHA.
- Outils de construction épinglés par empreinte (`packaging/build-constraints.txt`). Pour les mettre à
  jour : `echo hatchling | uv pip compile - --generate-hashes --universal --python-version 3.12 --no-header -o packaging/build-constraints.txt`

## Vérifié en local le 22 décembre 2026

Paquet installé dans un environnement neuf sous Windows, Ubuntu 24.04 et Kali, puis parcours complet
de `scripts/smoke_dist.py` (dossier, analyse, récupération, chronologie, rapport signé, interface) :
conforme sur les trois. L'archive source s'installe aussi sous Ubuntu et Kali. Le workflow lui-même n'a
jamais tourné.

L'essai a révélé un défaut, corrigé : installée par pip sous Windows, la commande n'écrivait pas en
UTF-8 quand sa sortie était redirigée.

```
uv build --build-constraints packaging/build-constraints.txt --require-hashes -o paquet
python scripts/verifier_paquet.py paquet
```
