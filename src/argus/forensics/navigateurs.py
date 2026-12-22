"""Lecture d'artefacts de navigateurs (historique et téléchargements).

Les bases viennent de l'image : le service en lit les octets et les écrit dans
un fichier temporaire, que ce module ouvre en lecture seule (`mode=ro`,
`immutable=1` : pas de journal, pas de verrou). Aucune écriture.

- Chrome / Edge : base « History » (SQLite). Temps WebKit, µs depuis 1601.
- Firefox : base « places.sqlite ». Temps Unix, µs depuis 1970.

Rien de sensible n'est déchiffré : seuls l'historique de navigation et les
téléchargements, en clair dans ces bases, sont lus.
"""

from __future__ import annotations

import sqlite3
from contextlib import closing

from argus.forensics import horodatage as ho
from argus.forensics.artefact import (
    ELEVEE,
    FIN_TELECHARGEMENT,
    NAVIGATION,
    TELECHARGEMENT,
    VISITE,
    Artefact,
)


def _basename(path: str) -> str:
    return path.replace("\\", "/").rstrip("/").split("/")[-1] if path else ""


def _ouvrir(path: str) -> sqlite3.Connection:
    return sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)


def _tables(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    return {r[0] for r in rows}


def reconnait(path: str) -> str | None:
    """Rend « chrome », « firefox » ou None selon la forme de la base."""
    try:
        with closing(_ouvrir(path)) as conn:
            tables = _tables(conn)
    except sqlite3.DatabaseError:
        return None
    if {"urls", "visits"} <= tables:
        return "chrome"
    if "moz_places" in tables:
        return "firefox"
    return None


def _chrome(conn: sqlite3.Connection, source: str) -> list[Artefact]:
    out: list[Artefact] = []
    tables = _tables(conn)
    if {"urls", "visits"} <= tables:
        for url, title, visit_time in conn.execute(
            "SELECT urls.url, urls.title, visits.visit_time "
            "FROM visits JOIN urls ON urls.id = visits.url ORDER BY visits.visit_time"
        ):
            out.append(
                Artefact(NAVIGATION, url, title or "", "visite",
                         ts_ns=ho.webkit_to_ns(visit_time), ts_kind=VISITE, confidence=ELEVEE,
                         detail={"source": source, "titre": title})  # fmt: skip
            )
    if "downloads" in tables:
        for target, taburl, total, end_time in conn.execute(
            "SELECT target_path, tab_url, total_bytes, end_time FROM downloads ORDER BY end_time"
        ):
            out.append(
                Artefact(TELECHARGEMENT, target or "", _basename(target or ""),
                         f"{total} octets" + (f", depuis {taburl}" if taburl else ""),
                         ts_ns=ho.webkit_to_ns(end_time), ts_kind=FIN_TELECHARGEMENT, confidence=ELEVEE,
                         detail={"source": source, "origine": taburl, "octets": total})  # fmt: skip
            )
    return out


def _firefox(conn: sqlite3.Connection) -> list[Artefact]:
    out: list[Artefact] = []
    tables = _tables(conn)
    if {"moz_places", "moz_historyvisits"} <= tables:
        for url, title, visit_date in conn.execute(
            "SELECT p.url, p.title, v.visit_date "
            "FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date"
        ):
            out.append(
                Artefact(NAVIGATION, url, title or "", "visite",
                         ts_ns=ho.unix_micros_to_ns(visit_date), ts_kind=VISITE, confidence=ELEVEE,
                         detail={"source": "firefox", "titre": title})  # fmt: skip
            )
    if {"moz_annos", "moz_anno_attributes"} <= tables:
        for content, date_added in conn.execute(
            "SELECT a.content, a.dateAdded FROM moz_annos a "
            "JOIN moz_anno_attributes t ON a.anno_attribute_id = t.id "
            "WHERE t.name = 'downloads/destinationFileURI' ORDER BY a.dateAdded"
        ):
            out.append(
                Artefact(TELECHARGEMENT, content or "", _basename(content or ""), "téléchargement",
                         ts_ns=ho.unix_micros_to_ns(date_added), ts_kind=FIN_TELECHARGEMENT, confidence=ELEVEE,
                         detail={"source": "firefox"})  # fmt: skip
            )
    return out


def lire(path: str, source: str = "") -> list[Artefact]:
    """Lit une base de navigateur. `source` nomme la base pour la traçabilité
    (p. ex. « Chrome: Users/paul/.../History »)."""
    famille = reconnait(path)
    if famille is None:
        return []
    with closing(_ouvrir(path)) as conn:
        return _chrome(conn, source or "chrome") if famille == "chrome" else _firefox(conn)
