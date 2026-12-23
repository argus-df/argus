"""EF-61 : l'onglet « Explorateur » charge l'arborescence paresseusement (point #11 de la relecture).

Sur un vrai disque de plusieurs millions de fichiers, tout matérialiser d'un coup ne tient pas.
Ces tests vérifient, sans écran (pytest-qt), qu'une grande arborescence synthétique s'ouvre sans
créer un nœud par fichier, que l'ouverture d'un dossier récupère ses enfants à la demande, et que
la sélection d'une entrée affiche toujours son détail.
"""

from __future__ import annotations

import pytest
from sqlalchemy import select

from argus.core.models import Analysis, Evidence, FileRecord, PartitionRecord
from argus.gui.common import Context
from argus.gui.explorer import FILE_ID, ExplorerTab
from argus.services import analysis, evidence
from conftest import CASE, USER_PW

FOLDERS = 20
FILES_PER_FOLDER = 50  # 20 dossiers × 50 fichiers + 20 dossiers + « BIG » = 1021 entrées injectées


def _inject_large_tree(db) -> int:
    """Greffe un gros sous-arbre « BIG » dans la dernière analyse de E-01. Renvoie le nombre d'entrées."""
    ev = db.scalar(select(Evidence).where(Evidence.label == "E-01"))
    an = db.scalar(
        select(Analysis)
        .where(Analysis.evidence_id == ev.id, Analysis.status == "terminee")
        .order_by(Analysis.id.desc())
    )
    part = db.scalar(
        select(PartitionRecord).where(PartitionRecord.analysis_id == an.id, PartitionRecord.fs_type.is_not(None))
    )
    count = 0

    def add(path: str, name: str, letters: str, size: int = 0) -> None:
        nonlocal count
        count += 1
        db.add(FileRecord(
            analysis_id=an.id, partition_id=part.id, path=path, name=name, stream=None,
            inode=str(100000 + count), meta_addr=100000 + count, type_letters=letters, size=size,
            mode=f"{letters}---------", fls_line="", body_line="",
        ))  # fmt: skip

    add("BIG", "BIG", "d/d")
    for i in range(FOLDERS):
        folder = f"d{i:03d}"
        add(f"BIG/{folder}", folder, "d/d")
        for j in range(FILES_PER_FOLDER):
            name = f"f{j:03d}.txt"
            add(f"BIG/{folder}/{name}", name, "r/r", size=10)
    an.file_count += count
    db.commit()
    return count


def _count_items(tree) -> int:
    def walk(item) -> int:
        return 1 + sum(walk(item.child(i)) for i in range(item.childCount()))

    return sum(walk(tree.topLevelItem(i)) for i in range(tree.topLevelItemCount()))


@pytest.fixture
def enriched(workspace, fat16):
    """Preuve FAT16 réelle, analysée, puis enrichie d'un gros sous-arbre synthétique « BIG »."""
    evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, fat16[0], "S-700")
    analysis.analyze(workspace.db, workspace.actor("tech"), CASE, "E-01")
    injected = _inject_large_tree(workspace.db)
    return workspace, injected


@pytest.fixture
def open_explorer(qtbot):
    contexts = []

    def _open(ws, username: str = "tech") -> ExplorerTab:
        ctx = Context(ws.paths)
        contexts.append(ctx)
        ctx.login(username, USER_PW)
        ex = ExplorerTab(ctx)
        qtbot.addWidget(ex)
        ex.load(CASE)
        return ex

    yield _open
    for ctx in contexts:
        ctx.close()


def test_explorer_opens_large_tree_without_materializing_every_node(enriched, open_explorer):
    ws, injected = enriched
    assert injected >= 1000
    ex = open_explorer(ws)

    # Une seule partition FAT16, et son premier niveau seulement.
    assert ex.tree.topLevelItemCount() == 1
    root = ex.tree.topLevelItem(0)
    assert "FAT16" in root.text(0)

    # Le dossier « BIG » est là, mais ses 1020 descendants ne sont pas encore matérialisés :
    # il ne porte que son enfant d'attente (la flèche d'expansion).
    big = next(root.child(i) for i in range(root.childCount()) if root.child(i).text(0) == "BIG")
    assert big.childCount() == 1
    assert _count_items(ex.tree) < 100  # très loin des 1021 entrées de la base


def test_expanding_a_folder_fetches_its_children_on_demand(enriched, open_explorer):
    ws, _ = enriched
    ex = open_explorer(ws)
    root = ex.tree.topLevelItem(0)
    big = next(root.child(i) for i in range(root.childCount()) if root.child(i).text(0) == "BIG")

    # Ouvrir « BIG » récupère ses 20 sous-dossiers — et eux seuls (chacun garde son enfant d'attente).
    big.setExpanded(True)
    assert big.childCount() == FOLDERS
    assert all(big.child(i).childCount() == 1 for i in range(FOLDERS))

    # Ouvrir un sous-dossier récupère à son tour ses 50 fichiers.
    sub = big.child(0)
    assert sub.text(0) == "d000"
    sub.setExpanded(True)
    assert sub.childCount() == FILES_PER_FOLDER

    # La sélection d'une entrée alimente toujours le détail (métadonnées).
    leaf = sub.child(0)
    ex.tree.setCurrentItem(leaf)
    assert ex.detail.file_id == leaf.data(0, FILE_ID)
    assert ex.detail.meta.rowCount() > 0


def test_find_item_unfolds_lazy_ancestors(enriched, open_explorer):
    ws, _ = enriched
    ex = open_explorer(ws)

    # find_item descend en chargeant chaque niveau paresseux, puis déplie les ancêtres trouvés.
    leaf = ex.find_item("BIG/d005/f010.txt")
    assert leaf is not None and leaf.text(0) == "f010.txt"
    parent = leaf.parent()
    assert parent.text(0) == "d005" and parent.isExpanded()
    assert parent.parent().text(0) == "BIG"

    # Une entrée réelle de l'image FAT16 reste atteignable de la même façon.
    assert ex.find_item("DOSSIER/LISTE.CSV") is not None
