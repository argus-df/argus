# Bibliothèques embarquées dans les exécutables

ARGUS DF est sous licence Apache 2.0. Les archives embarquent des bibliothèques qui gardent leur propre
licence ; les textes fournis par chacune sont dans `_internal/<bibliothèque>.dist-info/`.

Deux d'entre elles sont utilisées sous **LGPL version 3**, sans modification :

| Bibliothèque | Sources |
| --- | --- |
| Qt, PySide6 et Shiboken6 | <https://download.qt.io/official_releases/QtForPython/> et <https://download.qt.io/official_releases/qt/> |
| libewf (libewf-python) | <https://github.com/libyal/libewf> et <https://pypi.org/project/libewf-python/> |

Le texte de la LGPL et celui de la GPL sont dans `_internal/libewf_python-*.dist-info/licenses/`
(`COPYING.LESSER` et `COPYING`). Ces bibliothèques sont des fichiers séparés dans `_internal/` : vous
pouvez les remplacer par une version compatible. La recette de construction, `packaging/argus.spec`,
est publique : <https://github.com/argus-df/argus>.
