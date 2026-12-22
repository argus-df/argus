"""Phase 6 : parseur des navigateurs, contre des bases générées avec vérité terrain."""

from __future__ import annotations

import sqlite3

from argus.forensics import navigateurs as nav


def _familles(arts):
    return [a for a in arts if a.family == "navigation"], [a for a in arts if a.family == "telechargement"]


def test_reconnait(navigateurs):
    out, _ = navigateurs
    assert nav.reconnait(str(out / "History")) == "chrome"
    assert nav.reconnait(str(out / "places.sqlite")) == "firefox"


def test_chrome(navigateurs):
    out, truth = navigateurs
    visites, telechargements = _familles(nav.lire(str(out / "History"), "Chrome"))
    assert [a.subject for a in visites] == [v["sujet"] for v in truth["visites"]]
    assert [a.ts_ns for a in visites] == [v["ts_ns"] for v in truth["visites"]]
    assert all(a.ts_kind == "visite" for a in visites)
    assert [a.label for a in visites] == [v["libelle"] for v in truth["visites"]]
    assert [a.subject for a in telechargements] == [d["sujet"] for d in truth["chrome_telechargements"]]
    assert [a.ts_ns for a in telechargements] == [d["ts_ns"] for d in truth["chrome_telechargements"]]
    for a, d in zip(telechargements, truth["chrome_telechargements"]):
        assert str(d["octets"]) in a.value and d["origine"] in a.value
        assert a.ts_kind == "fin_telechargement"


def test_firefox(navigateurs):
    out, truth = navigateurs
    visites, telechargements = _familles(nav.lire(str(out / "places.sqlite")))
    assert [a.subject for a in visites] == [v["sujet"] for v in truth["visites"]]
    assert [a.ts_ns for a in visites] == [v["ts_ns"] for v in truth["visites"]]
    assert [a.subject for a in telechargements] == [d["sujet"] for d in truth["firefox_telechargements"]]
    assert [a.ts_ns for a in telechargements] == [d["ts_ns"] for d in truth["firefox_telechargements"]]


def test_base_inconnue(tmp_path):
    p = tmp_path / "autre.db"
    conn = sqlite3.connect(p)
    conn.execute("CREATE TABLE sans_rapport(x)")
    conn.commit()
    conn.close()
    assert nav.reconnait(str(p)) is None
    assert nav.lire(str(p)) == []


def test_fichier_non_sqlite(tmp_path):
    p = tmp_path / "pas_une_base.bin"
    p.write_bytes(b"ceci n'est pas une base SQLite")
    assert nav.reconnait(str(p)) is None
