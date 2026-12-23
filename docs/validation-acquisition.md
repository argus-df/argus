# Dossier de validation : module 2 — acquisition d'un support

Ce dossier rapporte la validation du module 2, le 23 décembre 2026. Comme pour les autres modules, il
publie aussi les écarts et les limites.

**Résultat en une ligne.** Les garde-fous (mandat, double validation, niveau L3, demande approuvée,
dossier clôturé) et les empreintes de source sont éprouvés **partout**, Windows compris, et au vert.
L'acquisition **réelle** — production du conteneur E01 puis RAW, et revérification contre la source —
exige `ewfacquire`/`dc3dd` (Linux) : elle est jouée par le job `acquisition` de la CI ; là où ces
outils manquent (Windows, Kali minimale), ces tests s'ignorent proprement.

## 1. Ce qui est éprouvé, et comment la vérité terrain est indépendante

La difficulté est d'avoir une **vérité terrain qui ne vienne pas d'ARGUS**. Trois niveaux :

1. **Empreintes de la source, calculées indépendamment.** La source de test est l'image FAT16 bâtie à
   la volée ([scripts/make_fat16_image.py](../scripts/make_fat16_image.py)). ARGUS la lit en un
   passage (`forensics/acquire.source_digests`, MD5/SHA-1/SHA-256/SHA-512). Ces empreintes servent de
   référence pour juger l'image produite.
2. **L'image produite est confrontée à cette référence.**
   - **RAW** (`dc3dd`) : l'image doit être **identique octet pour octet** → son SHA-256 recalculé doit
     égaler celui de la source.
   - **E01** (`ewfacquire`) : l'outil inscrit MD5 et SHA-1 de la source dans le conteneur ; ARGUS les
     relit (`forensics/image.ewf_stored_hashes`) et ils doivent égaler les empreintes recalculées
     indépendamment à l'étape 1. ARGUS recalcule par ailleurs le SHA-256/SHA-512 du conteneur produit,
     qui devient l'empreinte de la preuve.
   La vérité n'est donc jamais une sortie d'ARGUS confrontée à elle-même.
3. **Garde-fous et bout-en-bout.** Les refus (mandat absent, niveau insuffisant, approbateur =
   demandeur, demande non approuvée, dossier clôturé) et le parcours CLI complet (demande → approbation
   par un second L3 → exécution → preuve inscrite → `evidence verify` intacte → `evidence analyze`)
   sont joués dans [test_phase7_acquisition.py](../tests/test_phase7_acquisition.py) et
   [test_phase7_scenario.py](../tests/test_phase7_scenario.py).

## 2. Exécution effective

**Windows 11, Python 3.12, suite complète.** `uv run pytest -q` : **665 réussites, 10 ignorés**. Parmi
les ignorés, **4** sont les tests d'acquisition réelle (E01, RAW, et le parcours CLI) : `ewfacquire` et
`dc3dd` n'existent pas sous Windows. Les autres ignorés préexistent (corpus de disques et hives
absents du poste). Tout le reste du module tourne sous Windows : empreintes et état de source-fichier,
et les cinq refus de garde-fou.

Détail des 8 tests du module qui tournent sous Windows
([test_phase7_acquisition.py](../tests/test_phase7_acquisition.py)) :

| Test | Vérifie |
| --- | --- |
| `source_digests_et_etat_sur_fichier` | empreintes en un passage ; source-fichier → pas d'état de support (jamais fatal) |
| `request_exige_le_mandat` | dossier sans référence légale → refus, journal `acquisition.request` / `echec` |
| `request_refuse_sous_l3` | un technicien L2 → `PermissionDenied` |
| `request_refuse_format_inconnu` | format autre que `ewf`/`raw` → refus |
| `approbateur_doit_differer` | le demandeur ne peut pas approuver sa propre demande |
| `run_exige_une_demande_approuvee` | exécution d'une demande non approuvée → refus |
| `request_refuse_dossier_cloture` | dossier clôturé → `PermissionDenied` (lecture seule) |
| `view_refuse_non_affecte` | consultation par un compte non affecté → `PermissionDenied` |

**Acquisition réelle, en CI (job `acquisition`, Ubuntu).** Le job installe `ewf-tools`, `dc3dd`,
`hdparm`, `smartmontools` puis lance `tests/test_phase7_acquisition.py` et
`tests/test_phase7_scenario.py`. Les tests gardés (`test_acquisition_e01`, `test_acquisition_raw`,
`test_acquisition_visible_et_non_rejouable`, et le scénario CLI) y sont donc **réellement exercés** :
production du conteneur, concordance des empreintes source/image, inscription de la preuve,
revérification, non-rejouabilité. Aucun secret, aucun réseau, aucun root (source-fichier).

## 3. Habilitation et journal

- `acquisition.request`, `acquisition.run` et `acquisition.view` sont réservées à **L3 + affectation**.
  `acquisition.request`/`run` sont des actions d'écriture : refusées sur un dossier clôturé.
  L'administrateur, qui n'accède pas aux preuves, ne figure pas parmi les approbateurs d'acquisition.
- Chaque exécution inscrit au journal l'outil et sa version, la source et sa nature (bloc/fichier), le
  SHA-256 de la source **et** de l'image, le verdict de vérification et le bloqueur déclaré. La
  demande et son approbation (par l'autre expert) y figurent aussi : le scénario CLI vérifie la
  présence des trois entrées (`acquisition.request`, `acquisition.approve`, `acquisition.run`) et que
  la chaîne du journal reste intacte.

## 4. Limites et écarts

- **Pas de bloqueur d'écriture matériel garanti.** ARGUS ouvre la source en lecture seule et
  **journalise la déclaration** de l'opérateur ; il ne peut pas garantir le blocage matériel. Une
  discordance source/image est inscrite (`discordance`) et signalée, jamais masquée.
- **Vrai disque physique = root, pas encore en CI.** La validation acquiert une **source-fichier**.
  L'acquisition d'un périphérique bloc réel exige root ; un essai sur périphérique en boucle sous root
  reste à ajouter (hors périmètre minimal, voir la feuille de route).
- **Source de test FAT16.** Petite image bâtie à la volée, donc valable partout sans corpus. Elle
  éprouve la chaîne d'acquisition (qui est agnostique du système de fichiers) ; un disque partitionné
  de bout en bout passe par le corpus de référence, déjà couvert par `evidence add`/`analyze`.

## 5. Rejouer la validation

Garde-fous et empreintes (partout, sans outil) :

```
uv run pytest tests/test_phase7_acquisition.py -q
```

Acquisition réelle (Linux, avec les outils) :

```
sudo apt-get install -y ewf-tools dc3dd hdparm smartmontools
uv run pytest tests/test_phase7_acquisition.py tests/test_phase7_scenario.py -v -rs
```
