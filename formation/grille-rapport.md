# Grille de notation du rapport (bloc C5) et des questions ouvertes (bloc C6)

**Version 0.1 du 17 décembre 2026, à relire par un expert forensic.** Le correcteur note le
rapport signé que le candidat a produit avec ARGUS DF, sur 6 points, critère par critère. Il
justifie chaque point retiré en une phrase, que le candidat reçoit.

## Rapport (6 points)

| Critère | 0 | 0,5 | 1 |
| --- | --- | --- | --- |
| Intégrité | la vérification de l'image n'apparaît pas | empreintes données sans dire quand elles ont été vérifiées | empreintes à l'enregistrement et après l'analyse, concordantes, scellé cité |
| Méthode reproductible | on ne sait pas comment les résultats ont été obtenus | outils cités sans version ou sans paramètres | outils, versions, fuseau déclaré et opérations permettent de refaire l'analyse |
| Faits établis | conclusions sans trace à l'appui | traces citées, mais pas toutes situées (chemin, inode, date) | chaque fait renvoie à une trace précise de l'image |
| Faits et hypothèses séparés | une hypothèse présentée comme un fait | distinction faite, mais pas partout | chaque hypothèse est nommée comme telle, avec ce qui la soutient et ce qui la contredirait |
| Limites | aucune | limites génériques (« des données ont pu être effacées ») | limites propres au dossier : fichier partiel, métadonnées effacées, horodatage qui ne dit pas qui |
| Signature et vérification | rapport non signé, ou signature invalide | signé, sans mention de la vérification | signé avec ARGUS DF, vérification faite et mentionnée |

Le rapport est nul (0/6) s'il affirme qu'un fichier est intact ou restituable alors que le
candidat l'a classé autrement dans ses réponses : le rapport et les réponses doivent dire la
même chose.

## Questions ouvertes (bloc C6, 3 points chacune)

| Critère | Points |
| --- | --- |
| La réponse est juste et vérifiable : commande citée, sortie reproduite ou résumée | 1 |
| Elle dit ce que la trace établit | 1 |
| Elle dit ce que la trace n'établit pas, ou ce qui pourrait l'expliquer autrement | 1 |

### Ce qu'attend le correcteur, par scénario

- **Exercice 2, Q10** (« jamais ouvert F-2026-033.pdf ») : la date de dernière modification
  établit une écriture le 2 avril 2026 à 23:47:10 UTC ; elle ne dit ni qui a écrit, ni si le
  fichier a été ouvert. La date de dernier accès NTFS n'est pas fiable (mise à jour souvent
  désactivée ou différée sous Windows) : elle ne prouve ni l'ouverture ni son absence.
- **Exercice 3, Q12** (l'archive retrouvée par carving) : `blkls` montre que les blocs de
  l'archive sont libres ; ext4 a remis à zéro la taille et les extents de l'inode à la
  suppression, d'où « métadonnées seules » ; le carving retrouve l'archive parce que ses blocs
  étaient consécutifs et intacts, et les sommes de contrôle CRC du ZIP le confirment.
