# Interface graphique (EF-61)

**Résultat :** l'interface PySide6 offre les cinq écrans demandés par EF-61 : la liste des dossiers, l'explorateur de fichiers, le détail d'un fichier (métadonnées et hexadécimal), la chronologie et les rapports. Comme la CLI, elle n'appelle que les services. Chaque accès y est contrôlé et journalisé, et un refus s'affiche dans l'onglet concerné.

En intégration continue, 444 tests passent sur 444 sous Windows et sous Ubuntu, sans aucun test ignoré.
Exécution : <https://github.com/zedexfasho/argus/actions/runs/47607434604>.

## Lancer

```
argus-df gui                  # avec --home ou ARGUS_HOME, comme les autres commandes
argus-df-gui                  # même chose, sans console (Windows)
```

L'interface ouvre sa propre session : connexion par identifiant et mot de passe, déconnexion à la fermeture. La session de la CLI n'est pas réutilisée.

## Écrans

| Écran | Contenu | Niveau requis |
| --- | --- | --- |
| Dossiers | Dossiers où l'utilisateur est affecté (tous pour l'administrateur). | tout compte |
| Dossier | Fiche du dossier, équipe, preuves avec leur empreinte et leur état, vérification de l'empreinte d'une preuve. | L1 |
| Explorateur | Arborescence par partition avec taille, date de modification, inode, type réel ; supprimés et extensions trompeuses en rouge. Filtres : préfixe de chemin, supprimés, extensions trompeuses. | L2 |
| Détail d'un fichier | Métadonnées : MACB, dates `$FILE_NAME`, empreinte, type réel, EXIF, état de récupération d'un supprimé. Contenu en hexadécimal, page de 4 Kio par page de 4 Kio. Extraction avec fiche de provenance. | L2 |
| Chronologie | Événements filtrés (période, type, chemin, source, supprimés), affichés dans le fuseau choisi, export CSV avec provenance. | L2 |
| Rapports | Rapports signés du dossier, établissement et signature (phrase de passe demandée), vérification d'un rapport, ouverture du PDF. | L2 pour la liste, L3 pour établir, L1 pour vérifier |

## Ce qui a été ajouté au moteur

- `analysis.file_info` : le détail d'une entrée avec l'état de sa dernière récupération.
- `analysis.read_content` : la lecture d'une page du contenu d'une entrée dans l'image, en lecture seule, au plus 64 Kio. **Chaque lecture est journalisée** (`evidence.browse`, vue `hexadecimal`, position, longueur, octets lus) : le journal dit quelles parties d'un fichier ont été affichées et par qui. Le contenu n'est lu que lorsque l'enquêteur ouvre l'onglet « Hexadécimal ».
- `report.report_views` : la liste des rapports avec leur signataire. La CLI l'utilise aussi : aucune interface ne lit plus la base directement.

## Ce que les tests démontrent

L'interface est pilotée sans écran (pytest-qt, plateforme `offscreen`) sous Windows et sous Ubuntu, sur l'image FAT16 :

- **Connexion** : un mauvais mot de passe est refusé dans la fenêtre et journalisé ; la fermeture déconnecte.
- **Dossiers** : un technicien non affecté ne voit aucun dossier.
- **Refus** : l'opérateur L1 peut vérifier une preuve, mais l'explorateur, la chronologie et les rapports lui affichent « Niveau insuffisant ». Ces refus sont au journal : les onglets ne sont pas masqués, c'est le moteur qui refuse.
- **Explorateur** : le SHA-256 et le type réel affichés sont ceux de la vérité terrain. La vue hexadécimale commence par la signature JPEG, se pagine (4096 puis 904 octets d'un fichier de 5000), et chaque page lue figure au journal. Rien n'est lu tant que l'onglet n'est pas ouvert. L'extraction redonne l'empreinte de l'index.
- **Supprimés** : `_ECRET.DOC` apparaît avec son état de récupération « intact » et l'avertissement sur la réallocation.
- **Chronologie** : le filtre des supprimés, le changement de fuseau (Paris : `+01:00`), un fuseau inconnu refusé, l'export CSV qui n'écrase jamais.
- **Rapports** : refus au technicien, mauvaise phrase de passe, établissement par l'expert, vérification conforme puis « non conforme » après falsification du PDF.
- **Lecture hexadécimale** (service) : les pages recomposent le fichier exact (SHA-256 de la vérité terrain), y compris le fichier supprimé ; les limites et les entrées sans contenu sont refusées ; L1, technicien non affecté, administrateur et anonyme sont refusés.

## Limites connues

- **Opérations longues** : analyse et récupération restent en CLI (EF-60), conformément au cadrage « GUI pour l'exploration et la consultation ». L'établissement d'un rapport et la vérification d'une preuve bloquent la fenêtre le temps du calcul (curseur d'attente).
- **Très grands dossiers** : l'arborescence charge toutes les entrées de l'analyse d'un coup. C'est adapté aux images de démonstration, pas à un disque de plusieurs millions de fichiers.
- **Chronologie** : 5000 événements affichés au plus. Le total est indiqué, et l'export CSV contient tout.
- **Distribution** : l'exécutable autonome `argus-df-gui` est décrit dans [distribution.md](distribution.md).
