"""Génère des bases de navigateurs de test, déterministes, avec leur vérité terrain.

Produit une base « History » (Chrome/Edge) et une « places.sqlite » (Firefox)
à partir d'un même jeu de visites et de téléchargements connus. La vérité
terrain (navigateurs.truth.json) est ce jeu ; le parseur
(argus.forensics.navigateurs) doit le restituer à la nanoseconde.

Usage : python scripts/make_navigateurs.py <dossier_de_sortie>
Deux exécutions produisent des fichiers identiques (bases SQLite créées dans
le même ordre, sans horodatage de création propre).
"""

from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

from argus.forensics.horodatage import FILETIME_EPOCH


def ns(iso: str) -> int:
    """ISO 8601 UTC -> nanosecondes depuis 1970."""
    dt = datetime.fromisoformat(iso).replace(tzinfo=timezone.utc)
    return int(dt.timestamp()) * 1_000_000_000


def webkit(ns_value: int) -> int:
    """ns depuis 1970 -> µs depuis 1601 (temps WebKit/Chrome)."""
    return ns_value // 1000 + FILETIME_EPOCH * 1_000_000


def unix_us(ns_value: int) -> int:
    """ns depuis 1970 -> µs depuis 1970 (Firefox)."""
    return ns_value // 1000


# Jeu commun. (url, titre, visité_le ISO) et (chemin, origine, octets, fini_le ISO).
VISITES = [
    ("https://exemple.fr/", "Exemple — accueil", "2026-06-01T08:15:00"),
    ("https://messagerie.example/compose", "Nouveau message", "2026-06-01T09:42:30"),
    ("https://forum.illicite.test/sujet/42", "Sujet 42", "2026-06-02T22:05:10"),
]
TELECHARGEMENTS = [
    ("C:\\Users\\paul\\Downloads\\facture.pdf", "https://exemple.fr/factures", 48213, "2026-06-01T08:20:00"),
    ("C:\\Users\\paul\\Downloads\\archive.zip", "https://forum.illicite.test/dl", 10485760, "2026-06-02T22:10:45"),
]


def chrome_history(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER);
        CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);
        CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path TEXT, tab_url TEXT, total_bytes INTEGER, end_time INTEGER);
        """
    )
    for i, (url, title, iso) in enumerate(VISITES, start=1):
        conn.execute("INSERT INTO urls VALUES(?,?,?,?,?)", (i, url, title, 1, webkit(ns(iso))))
        conn.execute("INSERT INTO visits VALUES(?,?,?)", (i, i, webkit(ns(iso))))
    for i, (target, origin, total, iso) in enumerate(TELECHARGEMENTS, start=1):
        conn.execute("INSERT INTO downloads VALUES(?,?,?,?,?)", (i, target, origin, total, webkit(ns(iso))))
    conn.commit()
    conn.close()


def firefox_places(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER);
        CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER);
        CREATE TABLE moz_anno_attributes(id INTEGER PRIMARY KEY, name TEXT);
        CREATE TABLE moz_annos(id INTEGER PRIMARY KEY, place_id INTEGER, anno_attribute_id INTEGER, content TEXT, dateAdded INTEGER);
        """
    )
    for i, (url, title, iso) in enumerate(VISITES, start=1):
        conn.execute("INSERT INTO moz_places VALUES(?,?,?,?,?)", (i, url, title, 1, unix_us(ns(iso))))
        conn.execute("INSERT INTO moz_historyvisits VALUES(?,?,?)", (i, i, unix_us(ns(iso))))
    conn.execute("INSERT INTO moz_anno_attributes VALUES(1,'downloads/destinationFileURI')")
    for i, (target, _origin, _total, iso) in enumerate(TELECHARGEMENTS, start=1):
        uri = "file:///home/paul/Téléchargements/" + target.replace("\\", "/").split("/")[-1]
        conn.execute("INSERT INTO moz_annos VALUES(?,?,?,?,?)", (i, i, 1, uri, unix_us(ns(iso))))
    conn.commit()
    conn.close()


def truth() -> dict:
    visites = [
        {"famille": "navigation", "sujet": url, "libelle": title, "ts_ns": ns(iso), "ts_kind": "visite"}
        for url, title, iso in VISITES
    ]
    chrome_dl = [
        {"famille": "telechargement", "sujet": target, "octets": total, "origine": origin, "ts_ns": ns(iso)}
        for target, origin, total, iso in TELECHARGEMENTS
    ]
    firefox_dl = [
        {
            "famille": "telechargement",
            "sujet": "file:///home/paul/Téléchargements/" + target.replace("\\", "/").split("/")[-1],
            "ts_ns": ns(iso),
        }
        for target, _origin, _total, iso in TELECHARGEMENTS
    ]
    return {"visites": visites, "chrome_telechargements": chrome_dl, "firefox_telechargements": firefox_dl}


def main(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    chrome_history(out_dir / "History")
    firefox_places(out_dir / "places.sqlite")
    (out_dir / "navigateurs.truth.json").write_text(
        json.dumps(truth(), indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(f"Bases de navigateurs écrites dans {out_dir}")


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "tests/data/navigateurs"))
