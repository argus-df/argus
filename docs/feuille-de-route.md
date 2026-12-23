# Feuille de route

ARGUS DF 0.1.0 part d'une image disque déjà acquise et en clair. Ces modules entrent dans la cible de
l'outil depuis le 22 décembre 2026, dans cet ordre. **Les deux premiers sont livrés** : les artefacts
Windows (registre et navigateurs, voir [phase6.md](phase6.md) et sa [validation](validation-artefacts.md))
et l'acquisition d'un support (voir [phase7.md](phase7.md) et sa [validation](validation-acquisition.md)) ;
le reste est encore à faire.

Le principe reste celui d'ARGUS DF : ne pas réécrire des outils éprouvés, mais les piloter avec ce qui leur
manque, c'est-à-dire un dossier, un mandat, une habilitation, un journal et un rapport signé. Kali Linux les
fournit presque tous, d'où son rôle d'environnement de base.

| Ordre | Module | Ce qu'il apporterait | Outils dans Kali (relevé du 22 décembre 2026) |
| --- | --- | --- | --- |
| 1 ✅ | Artefacts Windows : registre et navigateurs (**livré**) ; journaux EVTX (à venir) | Programmes lancés, clés USB branchées, comptes, historique et téléchargements, versés dans la chronologie | `regipy` (embarqué), `libregf-utils`, `libevtx-utils`, `libesedb-utils`, `plaso` |
| 2 ✅ | Acquisition d'un support (**livré**) | Image E01 (`ewfacquire`) ou RAW (`dc3dd`) avec empreintes et état du support, inscrite d'office comme preuve, sous mandat et double validation | `ewf-tools`, `dc3dd`, `guymager`, `hdparm`, `smartmontools` |
| 3 | Déchiffrement : BitLocker, LUKS | Ouverture en lecture seule d'un volume dont on détient le mot de passe ou la clé de récupération | `dislocker`, `libbde-utils`, `cryptsetup-bin` |
| 4 | Mots de passe et empreintes | Recherche hors ligne sur des empreintes extraites d'une preuve du dossier | `john`, `hashcat` |
| 5 | Mémoire vive | Processus, connexions, clés et code injecté dans une capture mémoire | Volatility 3, absent des paquets de Kali : à installer par pip |
| 6 | Réseau | Sessions, fichiers et noms de domaine d'une capture PCAP | `tshark`, `zeek`, `suricata` |
| 7 | Mobile : sauvegardes Android et iOS | Messages, appels et contacts d'une sauvegarde | `adb`, `libimobiledevice-utils` |

Le module 1 complète ce qu'ARGUS DF sait déjà lire, sans matériel ni question légale nouvelle. Le module 2,
qui **crée la preuve d'origine**, est arrivé avec les deux premiers garde-fous ci-dessous (mandat et double
validation) ; le troisième, l'**habilitation liée à la certification**, a suivi comme garde-fou transverse et
conditionne déjà l'acquisition. Les modules 3 et 4 touchent à des secrets, brancheront leur domaine
d'habilitation et attendent les suivants.

## Garde-fous des modules sensibles (2, 3 et 4)

- **Mandat obligatoire.** ✅ *(bâti au module 2)* Sans référence de réquisition, d'ordonnance ou d'accord
  écrit, la commande refuse de démarrer. La référence reste facultative ailleurs ; seules ces commandes
  l'exigent.
- **Deux personnes.** ✅ *(bâti au module 2)* Un expert L3 demande, un autre approuve, comme pour la clôture
  d'un dossier (`acquisition request` puis `case approve`).
- **Habilitation liée à la certification.** ✅ *(bâti, transverse aux modules 2 à 4)* L'administrateur
  enregistre l'attestation de la personne avant de lui ouvrir ces commandes ; sans habilitation active pour le
  domaine, l'acte est refusé, quel que soit le niveau. Un domaine est câblé aujourd'hui (« acquisition ») ;
  les modules 3 et 4 brancheront les leurs. Voir [habilitation.md](habilitation.md).
- **Preuves du dossier seulement.** Aucune cible distante, aucun service en ligne.
- **Journal complet.** Outil, version, paramètres, empreintes en entrée et en sortie. Un mot de passe trouvé
  ou une clé n'y figure jamais en clair.
- **Cadre légal.** Le module 4 ne commence qu'après l'avis d'un juriste sur son périmètre.

Le code est ouvert : ces garde-fous rendent les actes traçables et opposables, ils n'empêchent pas une
personne malveillante de les retirer de sa propre copie.

## Ce qu'exige chaque module avant d'être annoncé

1. Des tests sur des images de référence publiques, avec une vérité terrain indépendante d'ARGUS DF.
2. Un dossier de validation qui publie aussi les échecs et les limites, comme pour la
   [récupération](validation-recuperation.md).
3. La suite complète au vert sur Kali, avec le Python du système.
4. Un bloc de compétences, un exercice et des questions d'examen dans la [formation](../formation/README.md).
