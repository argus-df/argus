# Publication sur PyPI

**État au 22 décembre 2026 : prête à lancer, rien n'est publié.** Le nom `argus-df` était libre ce jour-là
sur PyPI, mais il n'est pas réservé : seule une première publication le prend.

## Ce qu'il faut savoir avant

- **Publier rend le code public**, même si le dépôt GitHub reste privé.
- **C'est définitif.** Un numéro de version publié ne se réutilise jamais, même après suppression.
- Le paquet contient `src/argus` et sa page de présentation (`packaging/pypi.md`). Les tests, les
  scénarios de formation, les corrigés et les docs n'y sont pas ; `scripts/verifier_paquet.py` le
  contrôle.

## Garde-fous

- Rien ne part sans un lancement à la main depuis `main`, puis l'approbation du réviseur.
- `verifier_paquet.py --publication` refuse un paquet sans licence, avec un fichier ou une commande
  inattendus, ou dont la version n'est pas celle demandée.
- Pour bloquer de nouveau toute publication : remettre le classifieur `Private :: Do Not Upload` dans
  `pyproject.toml`. PyPI refuse un paquet qui le porte, et le contrôle aussi.

## Marche à suivre

1. **Licence : fait.** Apache 2.0, choisie le 22 décembre 2026 (`LICENSE`, `NOTICE`, `pyproject.toml`).
   Compatible avec les dépendances, que pip installe séparément. Les archives PyInstaller embarquent
   Qt et libewf (LGPL) : les licences tierces y sont jointes, dans `_internal/*.dist-info`.
2. **Anciennes commandes : fait.** `argus` et `argus-gui` sont retirées depuis le 22 décembre 2026 ; le
   contrôle du paquet refuse leur retour. Le module Python s'appelle toujours `argus`, comme celui
   d'un autre paquet PyPI : installer ARGUS DF dans son propre environnement (`pipx install`).
3. **Dépôt : fait.** <https://github.com/argus-df/argus>, public depuis le 22 décembre 2026.
4. **Environnement GitHub `pypi` : fait.** Réviseur requis `zedexfasho`, branche `main` seule. L'offre
   gratuite ne le protège que tant que le dépôt est public.
5. **PyPI : fait.** Le 22 décembre 2026, le compte `zedexfasho` a déclaré un « pending publisher » :
   projet `argus-df`, dépôt `argus-df/argus`, workflow `publier-pypi.yml`, environnement `pypi`.
6. **Verrou retiré : fait.** Attendre une CI verte sur ce commit.
7. **Lancer** *Actions → Publier sur PyPI → Run workflow* avec le numéro de version, puis approuver.

## Sécurité

- Aucun secret : l'identité OIDC du job est échangée contre un jeton de quelques minutes.
- Seul le job `publier` a `id-token: write`, et il n'exécute aucun code du dépôt.
- Détection de secrets et blocage à l'envoi actifs ; `main` ne peut être ni supprimée ni réécrite.
- Lancement manuel, depuis `main` seulement. Actions épinglées par SHA.
- Outils de construction épinglés par empreinte (`packaging/build-constraints.txt`). Pour les mettre à
  jour : `echo hatchling | uv pip compile - --generate-hashes --universal --python-version 3.12 --no-header -o packaging/build-constraints.txt`

## Vérifié en local le 22 décembre 2026

Paquet installé dans un environnement neuf sous Windows, Ubuntu 24.04 et Kali, puis parcours complet
de `scripts/smoke_dist.py` (dossier, analyse, récupération, chronologie, rapport signé, interface) :
conforme sur les trois. L'archive source s'installe aussi sous Ubuntu et Kali. Le workflow lui-même n'a
jamais tourné.

Le même jour, la suite complète (607 tests) est passée sur Kali avec son Python 3.14, et sous Windows avec
Python 3.12 et 3.13. Installé par pipx sur Kali, le paquet réussit le même parcours.

L'essai a révélé un défaut, corrigé : installée par pip sous Windows, la commande n'écrivait pas en
UTF-8 quand sa sortie était redirigée.

```
uv build --build-constraints packaging/build-constraints.txt --require-hashes -o paquet
python scripts/verifier_paquet.py paquet
```
