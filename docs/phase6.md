# Module 1 — Artefacts Windows : registre et navigateurs

Premier ajout à la cible d'ARGUS DF (feuille de route, 22 décembre 2026). À partir d'une image
**déjà acquise et analysée**, le module extrait des artefacts d'activité du registre Windows et des
navigateurs, les range dans le dossier avec la même rigueur que le reste (habilitation, journal
d'audit, empreinte de l'image revérifiée) et les verse dans la chronologie.

Il est **en lecture seule sur une preuve déjà au dossier** : il n'a besoin d'aucun des garde-fous
légaux des modules 2 à 4 (mandat, double validation, avis juriste). Il se range au niveau **L2
Technicien forensic**, comme l'analyse et la récupération.

## Ce qu'il lit

Rien n'est lu « en direct » : les hives de registre et les bases SQLite des navigateurs sont déjà
indexés comme fichiers par l'analyse (phase 2). Le service les repère par chemin, lit leurs octets
par le chemin d'extraction de TSK (comme `evidence extract`), et les confie à des parseurs purs.

| Famille | Source | Clés / tables | Horodatage |
| --- | --- | --- | --- |
| `systeme` | SOFTWARE | `CurrentVersion` (édition, version, build, propriétaire, installation) | installation |
| `systeme` | SYSTEM | `ComputerName`, `TimeZoneInformation` | — |
| `usb` | SYSTEM | `Enum\USBSTOR` + `Properties\{…}\0064/0066` | première et dernière connexion |
| `execution` | NTUSER.DAT | `…\Explorer\UserAssist\{GUID}\Count` (nom en ROT13) | dernière exécution |
| `compte` | SOFTWARE | `ProfileList` (profils locaux par SID) | — |
| `compte` | SAM | `…\Account\Users\<RID>` (structures `V` et `F`) | dernière connexion |
| `navigation` | Chrome/Edge `History`, Firefox `places.sqlite` | visites | date de visite |
| `telechargement` | Chrome/Edge `History`, Firefox `places.sqlite` + `moz_annos` | téléchargements | fin de téléchargement |

Tous les horodatages sont ramenés à la base commune d'ARGUS (nanosecondes UTC depuis 1970, voir
[`forensics/horodatage.py`](../src/argus/forensics/horodatage.py)) : FILETIME du registre, temps
WebKit de Chrome/Edge, microsecondes Unix de Firefox.

## Comment

- **Registre** : [`regipy`](https://github.com/mkorman90/regipy) (PyPI, pur Python, multiplateforme).
  Il résout `CurrentControlSet`, parcourt les sous-clés et décode les valeurs. Écartés : RegRipper et
  `reglookup` (Perl/C, Linux seulement, process externe — contraires au support Windows et au principe
  « pas de process distant »).
- **Navigateurs** : `sqlite3` de la bibliothèque standard, base ouverte en lecture seule
  (`?mode=ro&immutable=1`) sur une copie temporaire tirée de l'image.
- **Service** ([`services/artefacts.py`](../src/argus/services/artefacts.py)) : calqué sur la
  récupération. `artefacts extract` revérifie l'empreinte de l'image (EF-12), repère les cibles,
  lit, analyse, écrit un `ArtifactRun` et ses `ArtifactRecord`. Une source illisible est consignée
  dans `errors`, jamais fatale. Consultation (`artefacts registre`, `artefacts navigateurs`) et
  export JSON reproductible (`artefacts export`, horodatage d'exécution exclu).
- **Chronologie** : chaque artefact horodaté devient un `TimelineEvent` de source `REGISTRE` ou
  `NAVIGATEUR` (voir `timeline show --source REGISTRE`).

## Limites

- **Périmètre « ciblé ».** Hors module : shellbags, documents récents, Wi-Fi, autoruns, cookies,
  mots-clés de recherche, cache. Les journaux d'événements Windows (EVTX) sont le prochain incrément
  de cette même famille.
- **Structures binaires.** UserAssist, SAM `V`/`F` et les FILETIME des clés USB sont lus à des offsets
  fixes documentés ; une version de Windows qui en changerait la disposition donnerait une valeur
  fausse ou absente. Ces offsets sont éprouvés octet par octet (voir le dossier de validation).
- **Pas de garde-fou légal.** Volontaire : lecture seule sur une preuve déjà acquise. Les modules
  suivants, qui touchent à la preuve d'origine ou à des secrets, en ajouteront.

Validation : [validation-artefacts.md](validation-artefacts.md).
