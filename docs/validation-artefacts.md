# Dossier de validation : module 1 — artefacts Windows (registre et navigateurs)

Ce dossier rapporte la validation du module 1, le 22 décembre 2026, sur Windows 11 (Python 3.12,
suite complète) et dans un conteneur Debian doté de hivex (Python 3.13), image de référence de la
partie Linux. La même validation tourne en CI (jobs `tests` sous Ubuntu et Windows, et `kali`).

**Résultat en une ligne.** Les parseurs restituent à la nanoseconde près la vérité terrain de
chaque source (registre et navigateurs), la passe d'extraction aboutit proprement sur une image sans
cible comme avec des artefacts, et les accès sont tous habilités et journalisés. Aucune image n'a
été modifiée.

## 1. Ce qui est éprouvé, et comment la vérité terrain est indépendante

Le module lit des structures binaires (registre) et des bases SQLite (navigateurs). La difficulté
de validation est d'avoir une **vérité terrain qui ne vienne pas d'ARGUS**. Trois niveaux :

1. **Octets purs, vérité construite à la main.** Les structures les plus délicates (FILETIME,
   UserAssist, SAM `V`/`F`, ROT13, temps WebKit/Unix) sont lues par des fonctions pures, éprouvées
   contre des octets forgés dont chaque champ est connu
   ([test_phase6_registre.py](../tests/test_phase6_registre.py)). La vérité est l'octet écrit, pas
   une sortie d'ARGUS. Ces tests tournent **partout**, Windows compris.
2. **Vrais hives et vraies bases, lus par un tiers.** Des hives SOFTWARE/SYSTEM/SAM/NTUSER.DAT sont
   bâtis avec `hivex` (bibliothèque C indépendante,
   [scripts/make_registry_hives.py](../scripts/make_registry_hives.py)) et relus par `regipy` ; les
   bases Chrome/Edge et Firefox sont bâties avec `sqlite3`
   ([scripts/make_navigateurs.py](../scripts/make_navigateurs.py)). Les parseurs d'ARGUS doivent en
   restituer le jeu de clés connu ([test_phase6_hives.py](../tests/test_phase6_hives.py),
   [test_phase6_navigateurs.py](../tests/test_phase6_navigateurs.py)). Cela éprouve la navigation
   `regipy` (résolution de `CurrentControlSet`, parcours `USBSTOR`, chaînes de sous-clés, valeur par
   défaut, SAM) que les octets purs ne couvrent pas.
3. **Service de bout en bout.** La passe `artefacts extract` est jouée sur l'image FAT16 de test
   (revérification d'empreinte, repérage, journal), puis consultation, export et chronologie sur des
   artefacts injectés ([test_phase6_service.py](../tests/test_phase6_service.py)).

## 2. Exécution effective

**Windows 11, Python 3.12, suite complète.** `uv run pytest -q` : **637 réussites, 6 ignorés**. Les
6 ignorés sont les tests sur vrais hives (`test_phase6_hives.py`) : hivex n'existe que sous Linux, et
le corpus de hives n'est pas présent sur ce poste. Tous les autres tests du module tournent sous
Windows : octets purs du registre, navigateurs (bases générées à la volée), service.

**Conteneur Debian avec hivex, Python 3.13.** Les hives sont générés par
`scripts/make_registry_hives.py`, puis les parseurs d'ARGUS sont exécutés dessus. Chaque fonction
rend exactement la vérité terrain :

| Parseur | Attendu (extrait) | Lu par ARGUS |
| --- | --- | --- |
| `windows_version` | édition « Windows 10 Pro », build 19045, installation = 1 700 000 000 s | identique |
| `poste` | nom « PC-PAUL », fuseau « Romance Standard Time » | identique |
| `usb` | clé SanDisk, 1re et dernière connexion (ns) | identique à la ns |
| `userassist` | `C:\Users\paul\Downloads\aspirateur.exe` (ROT13), 4 exécutions, dernière exécution (ns) | identique |
| `profils` | compte « paul », SID complet | identique |
| `comptes_sam` | compte « paul » (structure `V`), dernière connexion (ns) | identique |

`test_phase6_hives.py` : **6 réussites** dans ce conteneur. En CI, les hives sont bâtis par le job
`reference-images` (étape « Hives de registre »), livrés avec le corpus, puis relus par `regipy`
(pur Python) sous Ubuntu **et** Windows.

## 3. Habilitation et journal

- `artefacts extract` est une action d'écriture réservée à **L2 + affectation** ; un opérateur L1
  affecté comme un technicien non affecté se la voient refuser (`PermissionDenied`). Idem pour la
  consultation (`artefacts.view`). Vérifié dans `test_phase6_service.py`.
- Chaque passe inscrit au journal d'audit l'action, le résultat, le nombre d'artefacts ; une image
  modifiée après l'analyse fait échouer la passe (`IntegrityFailure`) avec l'issue `discordance`.

## 4. Limites et écarts

- **Fidélité des données de test du registre.** Les hives de test portent les structures binaires
  **à la disposition qu'attend le parseur**. Le niveau 2 valide donc la navigation `regipy` et le
  branchement de bout en bout, pas le fait que ces offsets correspondent à toutes les versions de
  Windows. C'est le niveau 1 (octets purs, offsets documentés) qui fige cette hypothèse ; une image
  Windows réelle reste le prochain cran de validation.
- **Pas encore de bout-en-bout sur image NTFS réelle.** Le repérage des cibles (`_classer`) est
  éprouvé sur les chemins Windows exacts en test unitaire, et l'extraction d'octets réutilise le
  chemin déjà validé d'`evidence extract`. Mais aucun test ne fait encore `analyze → artefacts
  extract` sur une image NTFS contenant de vrais hives et bases. L'embarquer dans le corpus NTFS de
  CI est le complément prévu (voir la feuille de route).
- **Périmètre.** Voir [phase6.md](phase6.md) : shellbags, EVTX, cookies, etc. sont hors module.

## 5. Rejouer la validation

```
uv run pytest tests/test_phase6_registre.py tests/test_phase6_navigateurs.py tests/test_phase6_service.py -q
```

Pour les tests sur vrais hives, sous Linux avec hivex (`apt-get install python3-hivex`) :

```
python3 scripts/make_registry_hives.py tests/data/disks/hives
uv run pytest tests/test_phase6_hives.py -q
```
