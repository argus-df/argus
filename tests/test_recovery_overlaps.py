"""Entrées supprimées qui désignent les mêmes blocs (cas NIST CFReDS DFR-07).

Un fichier A est supprimé, un fichier B reprend ses blocs, puis B est supprimé à son tour :
aucun fichier alloué n'occupe ces blocs, mais ils contiennent les données de B.
"""

from __future__ import annotations

from argus.forensics import recovery as r


def state(runs, status=r.INTACT, confidence=r.FAIBLE, reason="Contenu relu en entier."):
    described = sum(n for _, n in runs)
    return r.DeletedState(
        status, confidence=confidence, reason=reason, resident=False, blocks_described=described,
        blocks_reallocated=0, first_block=runs[0][0], restored_size=512 * described, sha256="ab" * 32,
        real_type="texte", check_status=None, check_detail=None, runs=tuple(runs),
    )  # fmt: skip


def claim(addr, label, t, st):
    return r.Claim(addr, label, t, st)


def test_older_entry_loses_blocks_taken_by_a_newer_deleted_file():
    old = claim(5, "Capella.txt", 1_000, state([(100, 8)]))
    new = claim(9, "Fomalhaut.TXT", 2_000, state([(92, 8), (100, 8)]))
    a, b = r.resolve_overlaps([old, new])
    assert a.state == r.METADONNEES and a.sha256 is None and a.confidence is None
    assert "Fomalhaut.TXT" in a.reason and "8 bloc(s) sur 8" in a.reason
    assert b.state == r.INTACT and b.confidence == r.FAIBLE and "Capella.txt" in b.reason


def test_partial_overlap_gives_partiel():
    old = claim(5, "A", 1_000, state([(100, 8)]))
    new = claim(9, "B", 2_000, state([(104, 2)]))
    a, b = r.resolve_overlaps([old, new])
    assert a.state == r.PARTIEL and "2 bloc(s) sur 8" in a.reason and a.sha256 is not None
    assert b.state == r.INTACT


def test_undecidable_dates_downgrade_both():
    for t1, t2 in ((1_000, 1_000), (0, 2_000)):
        a, b = r.resolve_overlaps([claim(5, "A", t1, state([(100, 8)])), claim(9, "B", t2, state([(100, 8)]))])
        assert a.state == b.state == r.PARTIEL
        assert "les dates ne permettent pas" in a.reason and "« B »" in a.reason and "« A »" in b.reason


def test_two_names_of_one_entry_are_not_a_conflict():
    st = state([(100, 8)])
    a, b = r.resolve_overlaps([claim(5, "LONGNAME.TXT", 1_000, st), claim(5, "LONGNA~1.TXT", 2_000, st)])
    assert a == st and b == st and a.reason == st.reason


def test_disjoint_blocks_and_non_readable_entries_are_unchanged():
    a = state([(100, 8)])
    b = state([(108, 8)])
    gone = state([(100, 8)], status=r.METADONNEES, confidence=None)
    out = r.resolve_overlaps([claim(1, "A", 1, a), claim(2, "B", 2, b), claim(3, "C", 3, gone)])
    assert out == [a, b, gone] and [s.reason for s in out] == [a.reason, b.reason, gone.reason]


def test_verified_checksum_keeps_high_confidence_of_the_newer_file():
    old = claim(5, "A", 1_000, state([(100, 8)]))
    new = claim(9, "B.png", 2_000, state([(100, 8)], confidence=r.ELEVEE))
    _, b = r.resolve_overlaps([old, new])
    assert b.state == r.INTACT and b.confidence == r.ELEVEE
