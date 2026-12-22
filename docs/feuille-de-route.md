# Feuille de route

ARGUS DF 0.1.0 part d'une image disque déjà acquise et en clair. Ces modules entrent dans la cible de
l'outil depuis le 22 décembre 2026, dans cet ordre. **Le premier (registre et navigateurs) est livré**
(voir [phase6.md](phase6.md) et son [dossier de validation](validation-artefacts.md)) ; le reste est encore
à faire.

Le principe reste celui d'ARGUS DF : ne pas réécrire des outils éprouvés, mais les piloter avec ce qui leur
manque, c'est-à-dire un dossier, un mandat, une habilitation, un journal et un rapport signé. Kali Linux les
fournit presque tous, d'où son rôle d'environnement de base.

| Ordre | Module | Ce qu'il apporterait | Outils dans Kali (relevé du 22 décembre 2026) |
| --- | --- | --- | --- |
| 1 ✅ | Artefacts Windows : registre et navigateurs (**livré**) ; journaux EVTX (à venir) | Programmes lancés, clés USB branchées, comptes, historique et téléchargements, versés dans la chronologie | `regipy` (embarqué), `libregf-utils`, `libevtx-utils`, `libesedb-utils`, `plaso` |
| 2 | Acquisition d'un disque physique | Image E01 ou RAW avec empreintes et état du disque, enregistrée d'office comme preuve | `ewf-tools`, `dc3dd`, `guymager`, `hdparm`, `smartmontools` |
| 3 | Déchiffrement : BitLocker, LUKS | Ouverture en lecture seule d'un volume dont on détient le mot de passe ou la clé de récupération | `dislocker`, `libbde-utils`, `cryptsetup-bin` |
| 4 | Mots de passe et empreintes | Recherche hors ligne sur des empreintes extraites d'une preuve du dossier | `john`, `hashcat` |
| 5 | Mémoire vive | Processus, connexions, clés et code injecté dans une capture mémoire | Volatility 3, absent des paquets de Kali : à installer par pip |
| 6 | Réseau | Sessions, fichiers et noms de domaine d'une capture PCAP | `tshark`, `zeek`, `suricata` |
| 7 | Mobile : sauvegardes Android et iOS | Messages, appels et contacts d'une sauvegarde | `adb`, `libimobiledevice-utils` |

Le premier module complète ce qu'ARGUS DF sait déjà lire, sans matériel ni question légale nouvelle. Les
modules 2 à 4 touchent à la preuve d'origine ou à des secrets : ils attendent les garde-fous ci-dessous.

## Garde-fous à construire avec les modules sensibles (2, 3 et 4)

- **Mandat obligatoire.** Sans référence de réquisition, d'ordonnance ou d'accord écrit, la commande refuse
  de démarrer. Aujourd'hui, `case create --reference` est facultatif.
- **Deux personnes.** Un expert L3 demande, un autre approuve, comme pour la clôture d'un dossier.
- **Habilitation liée à la certification.** L'administrateur enregistre l'attestation de la personne avant de
  lui ouvrir ces commandes.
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
