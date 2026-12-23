"""Onglet « Explorateur » : arborescence indexée et détail d'un fichier (métadonnées, hexadécimal, extraction)."""

from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QFileDialog, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QPlainTextEdit, QPushButton,
    QSplitter, QTabWidget, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget,
)  # fmt: skip
from sqlalchemy import select

from argus.core import clock
from argus.core.models import FileRecord, PartitionRecord
from argus.gui.common import ALERT, MUTED, Banner, Context, attempt, fill_table, make_table, monospace, yes
from argus.gui.hexdump import format_hex
from argus.services import analysis, evidence

PAGE = 4096
FILE_ID = Qt.ItemDataRole.UserRole
PART_ID = Qt.ItemDataRole.UserRole + 1   # dossier paresseux : partition à interroger pour ses enfants
DIR_PATH = Qt.ItemDataRole.UserRole + 2  # dossier paresseux : son chemin (vide pour une racine de partition)
LOADED = Qt.ItemDataRole.UserRole + 3    # dossier paresseux : enfants déjà matérialisés


def _like_escape(value: str) -> str:
    """Échappe les métacaractères LIKE (\\, %, _) pour comparer un préfixe de chemin littéralement."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _date(ns: int | None, local: bool) -> str:
    value = clock.iso_ns(ns or 0)
    if value is None:
        return "—"
    return value.rstrip("Z") + " (heure locale de l'appareil)" if local else value


def metadata_rows(info: analysis.FileInfo) -> list[tuple[str, str]]:
    """Métadonnées d'une entrée, dans l'ordre d'affichage."""
    f, p = info.record, info.partition
    local = bool(p.local_time)
    rows = [
        ("Chemin", "/" + f.path + (f":{f.stream}" if f.stream else "")),
        ("Partition", f"{p.addr} — {p.description}"),
        ("Système de fichiers", p.fs_type or "—"),
        ("Inode / entrée MFT", f.inode),
        ("Type", f.type_letters),
        ("Supprimé", yes(f.deleted)),
        ("Réalloué", yes(f.realloc)),
        ("Taille", f"{f.size} octets"),
        ("Mode", f.mode),
        ("UID / GID", f"{f.uid} / {f.gid}"),
        ("Modifié (m)", _date(f.mtime_ns, local)),
        ("Accédé (a)", _date(f.atime_ns, local)),
        ("Métadonnées changées (c)", _date(f.ctime_ns, local)),
        ("Créé (b)", _date(f.crtime_ns, local)),
    ]
    if f.fn_attr_id is not None:
        rows += [
            ("$FILE_NAME modifié", _date(f.fn_mtime_ns, False)),
            ("$FILE_NAME accédé", _date(f.fn_atime_ns, False)),
            ("$FILE_NAME changé", _date(f.fn_ctime_ns, False)),
            ("$FILE_NAME créé", _date(f.fn_crtime_ns, False)),
        ]
    rows += [
        ("SHA-256 (index)", f.sha256 or "—"),
        ("Type réel", f.real_type or "—"),
        ("Extension", f.extension or "—"),
        ("Extension cohérente", yes(f.coherent)),
        ("Verdict de type", f.type_reason or "—"),
    ]
    if f.exif:
        rows += [(f"EXIF : {k}", str(v)) for k, v in json.loads(f.exif).items()]
    if f.error:
        rows.append(("Erreur de lecture", f.error))
    s = info.recovery_state
    if s is not None:
        rows += [
            ("Récupération : état", s.state), ("Récupération : confiance", s.confidence or "—"),
            ("Récupération : méthode", s.method), ("Récupération : motif", s.reason),
            ("Récupération : SHA-256", s.sha256 or "—"),
        ]  # fmt: skip
    elif f.deleted:
        rows.append(("Récupération", "non lancée (argus-df evidence recover)"))
    return rows


class FileDetail(QWidget):
    """Détail d'une entrée : métadonnées, contenu en hexadécimal page par page, extraction."""

    def __init__(self, ctx: Context, banner: Banner):
        super().__init__()
        self.ctx, self.banner = ctx, banner
        self.number = self.label = None
        self.file_id: int | None = None
        self.size = 0
        self.offset = 0
        self.hex_loaded_for: tuple | None = None

        self.title = QLabel("Sélectionnez un fichier dans l'arborescence.")
        self.title.setWordWrap(True)
        self.meta = make_table(["Propriété", "Valeur"], stretch=1)
        self.meta.setWordWrap(True)
        self.hex = QPlainTextEdit()
        self.hex.setReadOnly(True)
        font = monospace()
        font.setPointSize(9)
        self.hex.setFont(font)
        self.hex.setMinimumWidth(self.hex.fontMetrics().horizontalAdvance("0" * 80) + 30)
        self.hex.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.position = QLabel()
        self.previous = QPushButton("◀ Page précédente")
        self.next = QPushButton("Page suivante ▶")
        self.previous.clicked.connect(lambda: self.show_page(self.offset - PAGE))
        self.next.clicked.connect(lambda: self.show_page(self.offset + PAGE))
        nav = QHBoxLayout()
        nav.addWidget(self.previous)
        nav.addWidget(self.next)
        nav.addWidget(self.position, 1)
        hex_page = QWidget()
        hex_layout = QVBoxLayout(hex_page)
        hex_layout.setContentsMargins(0, 0, 0, 0)
        hex_layout.addLayout(nav)
        hex_layout.addWidget(self.hex)
        self.tabs = QTabWidget()
        self.tabs.addTab(self.meta, "Métadonnées")
        self.tabs.addTab(hex_page, "Hexadécimal")
        self.tabs.currentChanged.connect(self._tab_changed)
        self.extract_button = QPushButton("Extraire avec sa provenance…")
        self.extract_button.clicked.connect(self._extract_dialog)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.title)
        layout.addWidget(self.tabs, 1)
        layout.addWidget(self.extract_button)
        self.reset()

    def reset(self) -> None:
        self.file_id = None
        self.hex_loaded_for = None
        self.title.setText("Sélectionnez un fichier dans l'arborescence.")
        fill_table(self.meta, [])
        self.hex.setPlainText("")
        self.position.setText("")
        for w in (self.previous, self.next, self.extract_button):
            w.setEnabled(False)

    def load(self, number: str, label: str, file_id: int) -> bool:
        self.reset()
        ok, info = attempt(self.banner, analysis.file_info, self.ctx.db, self.ctx.actor, number, label, file_id)
        if not ok:
            return False
        self.number, self.label, self.file_id = number, label, file_id
        f = info.record
        self.size = f.size
        self.offset = 0
        regular = f.type_letters.endswith("/r") and not (f.meta_addr == 0 and f.deleted)
        warning = " — supprimé : contenu restitué par TSK, ses blocs ont pu être réalloués" if f.deleted else ""
        self.title.setText(f"<b>{label} · /{f.path}{':' + f.stream if f.stream else ''}</b>{warning}")
        rows = metadata_rows(info)
        fill_table(self.meta, [list(r) for r in rows])
        self.meta.resizeRowsToContents()
        self.extract_button.setEnabled(regular)
        if not regular:
            self.hex.setPlainText("Pas de contenu lisible pour ce type d'entrée.")
        elif self.tabs.currentIndex() == 1:
            self.show_page(0)
        return True

    def _tab_changed(self, index: int) -> None:
        # Le contenu n'est lu (et journalisé) que si l'enquêteur ouvre la vue hexadécimale.
        if index == 1 and self.file_id is not None and self.extract_button.isEnabled():
            if self.hex_loaded_for != (self.file_id, self.offset):
                self.show_page(self.offset)

    def show_page(self, offset: int) -> None:
        if self.file_id is None:
            return
        offset = max(0, min(offset, max(0, (self.size - 1) // PAGE * PAGE)))
        ok, page = attempt(
            self.banner, analysis.read_content, self.ctx.db, self.ctx.actor, self.number, self.label, self.file_id, offset, PAGE
        )  # fmt: skip
        if not ok:
            return
        self.offset = offset
        self.hex_loaded_for = (self.file_id, offset)
        self.hex.setPlainText(format_hex(page.data, offset) if page.data else "(contenu vide)")
        end = offset + len(page.data)
        self.position.setText(f"Octets {offset} à {max(offset, end - 1)} sur {page.size}")
        self.previous.setEnabled(offset > 0)
        self.next.setEnabled(end < page.size)

    def _extract_dialog(self) -> None:
        target = QFileDialog.getExistingDirectory(self, "Dossier de destination de l'extraction")
        if target:
            self.extract_to(Path(target))

    def extract_to(self, dest_dir: Path):
        ok, result = attempt(
            self.banner, analysis.extract, self.ctx.db, self.ctx.actor, self.number, self.label, self.file_id, dest_dir
        )  # fmt: skip
        if ok:
            note = {
                True: "empreinte identique à l'index",
                False: "ATTENTION : contenu différent de l'index, l'image a changé",
                None: "fichier supprimé : intégrité non établie",
            }[result.concordant]
            show = self.banner.error if result.concordant is False else self.banner.info
            show(f"Extrait vers {result.path} (SHA-256 {result.sha256} ; {note}). Provenance : {result.provenance_path.name}")
        return result


class ExplorerTab(QWidget):
    COLUMNS = ["Nom", "Taille", "Modifié (UTC)", "Inode", "Type réel", "Remarque"]

    def __init__(self, ctx: Context):
        super().__init__()
        self.ctx = ctx
        self.number: str | None = None
        self.analysis_id: int | None = None  # dernière analyse affichée, pour les requêtes par dossier
        self._local: dict[int, bool] = {}    # partition → horodatages en heure locale de l'appareil
        self.banner = Banner()
        self.evidence = QComboBox()
        self.prefix = QLineEdit()
        self.prefix.setPlaceholderText("Préfixe de chemin, ex. docs/")
        self.deleted_only = QCheckBox("Supprimés seulement")
        self.incoherent_only = QCheckBox("Extensions trompeuses seulement")
        show = QPushButton("Afficher")
        show.clicked.connect(self.refresh)
        self.evidence.activated.connect(lambda _: self.refresh())
        filters = QHBoxLayout()
        for w in (QLabel("Preuve :"), self.evidence, self.prefix, self.deleted_only, self.incoherent_only, show):
            filters.addWidget(w)
        self.count = QLabel()
        self.count.setStyleSheet(f"color: {MUTED.name()}")

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(self.COLUMNS)
        self.tree.setUniformRowHeights(True)
        self.tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.tree.header().setStretchLastSection(False)
        self.tree.currentItemChanged.connect(self._selected)
        self.tree.itemExpanded.connect(self._expanded)
        self.detail = FileDetail(ctx, self.banner)
        split = QSplitter()
        split.addWidget(self.tree)
        split.addWidget(self.detail)
        split.setSizes([540, 700])

        layout = QVBoxLayout(self)
        layout.addWidget(self.banner)
        layout.addLayout(filters)
        layout.addWidget(split, 1)
        layout.addWidget(self.count)

    def load(self, number: str) -> None:
        self.number = number
        self.banner.clear_message()
        self.tree.clear()
        self.detail.reset()
        self.evidence.clear()
        ok, items = attempt(self.banner, evidence.list_evidence, self.ctx.db, self.ctx.actor, number)
        for e in items or []:
            self.evidence.addItem(f"{e.label} — scellé {e.seal_number}", e.label)
        if items:
            self.refresh()

    @property
    def label(self) -> str | None:
        return self.evidence.currentData()

    def refresh(self) -> None:
        self.banner.clear_message()
        self.tree.clear()
        self.detail.reset()
        self.count.setText("")
        self.analysis_id = None
        self._local = {}
        if not self.label:
            return
        ok, result = attempt(self.banner, analysis.partitions, self.ctx.db, self.ctx.actor, self.number, self.label)
        if not ok:
            return
        current, parts = result
        self.analysis_id = current.id
        self._local = {p.id: bool(p.local_time) for p in parts}
        flt = analysis.FileFilter(
            prefix=self.prefix.text().strip() or None,
            deleted_only=self.deleted_only.isChecked(),
            incoherent_only=self.incoherent_only.isChecked(),
        )
        info = f"analyse {current.id} du {current.finished_at[:19]} UTC"
        if flt.prefix or flt.deleted_only or flt.incoherent_only:
            # Vue filtrée : le résultat est déjà borné par le filtre, on bâtit l'arbre d'un seul tenant.
            ok, records = attempt(self.banner, analysis.files, self.ctx.db, self.ctx.actor, self.number, self.label, flt)
            if ok:
                self._populate(parts, records)
                self.count.setText(f"{len(records)} entrée(s) indexée(s) — {info}")
        else:
            # Vue complète : chargement paresseux, dossier par dossier, pour tenir sur des millions d'entrées.
            self._populate_lazy(parts)
            self.count.setText(f"{current.file_count} entrée(s) indexée(s) — {info}")

    def _decorate(self, item: QTreeWidgetItem, rec: FileRecord, local: bool) -> None:
        """Renseigne les colonnes d'une entrée (nom, taille, date, inode, type réel, remarque) et son FILE_ID."""
        label = rec.name + (f":{rec.stream}" if rec.stream else "")
        date = (clock.iso_ns(rec.mtime_ns) or "—")[:19]
        notes = []
        if rec.deleted:
            notes.append("supprimé")
        if rec.coherent is False:
            notes.append("extension trompeuse")
        if local and rec.mtime_ns:
            date += " (local)"
        values = [label, str(rec.size), date, rec.inode, rec.real_type or "", ", ".join(notes)]
        for col, value in enumerate(values):
            item.setText(col, value)
            if notes:
                item.setForeground(col, ALERT)
        item.setData(0, FILE_ID, rec.id)

    def _populate(self, parts: list[PartitionRecord], records: list[FileRecord]) -> None:
        """Vue filtrée : bâtit tout l'arbre à partir des entrées déjà bornées par le filtre."""
        roots: dict[int, QTreeWidgetItem] = {}
        nodes: dict[tuple[int, str], QTreeWidgetItem] = {}
        local = {p.id: bool(p.local_time) for p in parts}
        assigned: set[tuple[int, str]] = set()  # dossiers déjà portés par une entrée de l'index
        for p in parts:
            if p.fs_type:
                item = QTreeWidgetItem([f"Partition {p.addr} — {p.fs_type} ({p.description})"])
                self.tree.addTopLevelItem(item)
                roots[p.id] = item

        def folder(pid: int, path: str) -> QTreeWidgetItem:
            if not path:
                return roots[pid]
            key = (pid, path)
            if key not in nodes:
                parent_path, _, name = path.rpartition("/")
                nodes[key] = QTreeWidgetItem(folder(pid, parent_path), [name])
            return nodes[key]

        for f in records:
            if f.partition_id not in roots:
                continue
            parent_path = f.path.rpartition("/")[0]
            if f.stream:
                item = QTreeWidgetItem(folder(f.partition_id, f.path if f.type_letters.startswith("d") else parent_path))
            elif f.type_letters.startswith("d") and (f.partition_id, f.path) not in assigned:
                item = folder(f.partition_id, f.path)
                assigned.add((f.partition_id, f.path))
            else:
                item = QTreeWidgetItem(folder(f.partition_id, parent_path))
            self._decorate(item, f, local[f.partition_id])
        for root in roots.values():
            root.setExpanded(True)
        for col in range(1, len(self.COLUMNS)):
            self.tree.resizeColumnToContents(col)

    def _populate_lazy(self, parts: list[PartitionRecord]) -> None:
        """Vue complète : une racine par partition ; les enfants de chaque dossier sont chargés à l'ouverture."""
        for p in parts:
            if not p.fs_type:
                continue
            root = QTreeWidgetItem([f"Partition {p.addr} — {p.fs_type} ({p.description})"])
            self.tree.addTopLevelItem(root)
            root.setData(0, PART_ID, p.id)
            root.setData(0, DIR_PATH, "")
            self._load_children(root)
            root.setExpanded(True)
        for col in range(1, len(self.COLUMNS)):
            self.tree.resizeColumnToContents(col)

    def _expanded(self, item: QTreeWidgetItem) -> None:
        self._ensure_loaded(item)

    def _ensure_loaded(self, item: QTreeWidgetItem) -> None:
        """Charge les enfants d'un dossier paresseux la première fois qu'on en a besoin (ouverture ou recherche)."""
        if item.data(0, PART_ID) is None or item.data(0, LOADED):
            return
        self._load_children(item)

    def _load_children(self, item: QTreeWidgetItem) -> None:
        item.setData(0, LOADED, True)
        item.takeChildren()  # retire l'enfant d'attente qui portait la flèche d'expansion
        part_id = item.data(0, PART_ID)
        ok, records = attempt(self.banner, self._fetch_children, part_id, item.data(0, DIR_PATH))
        if not ok:
            return
        local = self._local.get(part_id, False)
        for rec in records:
            child = QTreeWidgetItem(item)
            self._decorate(child, rec, local)
            if not rec.stream and rec.type_letters.startswith("d"):
                child.setData(0, PART_ID, part_id)
                child.setData(0, DIR_PATH, rec.path)
                child.setData(0, LOADED, False)
                QTreeWidgetItem(child)  # enfant d'attente : affiche la flèche sans charger le sous-arbre

    def _fetch_children(self, part_id: int, parent_path: str) -> list[FileRecord]:
        """Entrées directement contenues dans un dossier : requête bornée via la session portée par Context."""
        query = select(FileRecord).where(
            FileRecord.analysis_id == self.analysis_id, FileRecord.partition_id == part_id
        )
        if parent_path:
            prefix = _like_escape(parent_path) + "/"
            query = query.where(FileRecord.path.like(prefix + "%", escape="\\"))
            query = query.where(~FileRecord.path.like(prefix + "%/%", escape="\\"))
        else:
            query = query.where(~FileRecord.path.like("%/%"))
        query = query.order_by(FileRecord.path, FileRecord.inode)
        # Le LIKE de SQLite ignore la casse : on confirme le parent exact côté Python.
        return [r for r in self.ctx.db.scalars(query) if r.path.rpartition("/")[0] == parent_path]

    def find_item(self, path: str) -> QTreeWidgetItem | None:
        """Élément de l'arborescence dont le chemin (depuis la partition, « / » compris) est donné.

        Déplie les dossiers paresseux au fil de la descente, puis ouvre les ancêtres trouvés.
        """
        names = [n for n in path.strip("/").split("/") if n]
        for i in range(self.tree.topLevelItemCount()):
            item = self.tree.topLevelItem(i)
            self._ensure_loaded(item)
            for name in names:
                child = next((item.child(j) for j in range(item.childCount()) if item.child(j).text(0) == name), None)
                if child is None:
                    item = None
                    break
                item = child
                self._ensure_loaded(item)
            if item is not None:
                parent = item.parent()
                while parent is not None:
                    parent.setExpanded(True)
                    parent = parent.parent()
                return item
        return None

    def _selected(self, current: QTreeWidgetItem | None, _previous) -> None:
        file_id = current.data(0, FILE_ID) if current else None
        if file_id is None:
            self.detail.reset()
            return
        self.banner.clear_message()
        self.detail.load(self.number, self.label, file_id)

