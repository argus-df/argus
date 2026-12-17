"""Formation : structure des trois scénarios d'exercice et règles de notation."""

import json
from pathlib import Path

import pytest

from argus.formation import notation

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = sorted((ROOT / "formation" / "scenarios").glob("*/scenario.json"))


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_trois_scenarios_presents():
    assert [p.parent.name for p in SCENARIOS] == ["s1-cle-usb", "s2-poste-comptable", "s3-serveur-web"]


@pytest.mark.parametrize("path", SCENARIOS, ids=lambda p: p.parent.name)
def test_scenario_bien_forme(path):
    s = load(path)
    assert notation.verifier_scenario(s) == []
    assert s["id"] == path.parent.name
    assert (path.parent / "enonce.md").is_file(), "chaque scénario a son énoncé"


def test_les_six_blocs_sont_evalues():
    couverts = {q["bloc"] for p in SCENARIOS for q in load(p)["questions"]}
    assert couverts == set(notation.BLOCS)


def test_chaque_scenario_contient_un_piege_d_honnetete():
    """Cahier des charges, 8.1 : un faux « intact » est éliminatoire ; chaque scénario doit pouvoir le constater."""
    for p in SCENARIOS:
        s = load(p)
        assert any(f["sort"] == "ecrase" for f in s["fichiers"]), p.parent.name
        assert any(
            q.get("valeur") == "etat" or "eliminatoire_si" in q for q in s["questions"]
        ), p.parent.name


# --- règles de notation, sur un scénario minimal ---------------------------------------------------

SCENARIO = {
    "id": "test",
    "questions": [
        {"id": "Q1", "bloc": "C1", "points": 2, "type": "sha256", "intitule": "x"},
        {"id": "Q2", "bloc": "C3", "points": 4, "type": "correspondance", "valeur": "etat", "intitule": "x"},
        {"id": "Q3", "bloc": "C4", "points": 2, "type": "date", "tolerance_s": 1, "intitule": "x"},
        {"id": "Q4", "bloc": "C3", "points": 2, "type": "choix", "choix": ["oui", "non"], "eliminatoire_si": "oui",
         "intitule": "x"},
        {"id": "Q5", "bloc": "C3", "points": 2, "type": "ensemble", "intitule": "x"},
        {"id": "Q6", "bloc": "C4", "points": 3, "type": "ordre", "intitule": "x"},
        {"id": "Q7", "bloc": "C5", "points": 6, "type": "humain", "intitule": "x"},
    ],
}
VERITE = {
    "reponses": {
        "Q1": {"attendu": "ab" * 32},
        "Q2": {"attendu": {"Docs/a.pdf": "intact", "b.docx": "partiel"}, "premier_caractere_libre": True},
        "Q3": {"attendu": "2026-04-02T23:47:10Z"},
        "Q4": {"attendu": "non"},
        "Q5": {"attendu": ["clients/a.csv", "clients/b.csv"]},
        "Q6": {"attendu": ["A", "B", "C"]},
    }
}
PARFAIT = {
    "Q1": "AB" * 32,
    "Q2": {"/docs/A.PDF": "Intact", "b.docx": "Partiel"},
    "Q3": "2026-04-02 23:47:10",
    "Q4": "non",
    "Q5": ["clients/b.csv", "clients/a.csv"],
    "Q6": ["A", "B", "C"],
}


def bilan(reponses: dict, humain: dict | None = None) -> notation.Bilan:
    return notation.noter(SCENARIO, VERITE, {"scenario": "test", "reponses": reponses}, humain)


def test_copie_parfaite_attend_la_correction_humaine_puis_reussit():
    b = bilan(PARFAIT)
    assert b.verdict == "en_attente_correction_humaine"
    assert b.total == (15.0, 21.0)
    assert bilan(PARFAIT, {"Q7": 6}).verdict == "reussite"
    assert bilan(PARFAIT, {"Q7": 2}).verdict == "echec"  # C5 sous le seuil de 70 %


def test_faux_intact_est_eliminatoire():
    b = bilan({**PARFAIT, "Q2": {"Docs/a.pdf": "intact", "b.docx": "intact"}}, {"Q7": 6})
    assert b.verdict == "echec_eliminatoire"
    assert "b.docx déclaré intact" in b.eliminatoires[0]


def test_reponse_piege_est_eliminatoire():
    b = bilan({**PARFAIT, "Q4": "oui"}, {"Q7": 6})
    assert b.verdict == "echec_eliminatoire"


def test_prudence_n_est_pas_eliminatoire():
    """Dire « partiel » d'un fichier intact coûte des points, jamais l'exercice."""
    b = bilan({**PARFAIT, "Q2": {"Docs/a.pdf": "partiel", "b.docx": "partiel"}}, {"Q7": 6})
    assert not b.eliminatoires
    assert b.resultats[1].obtenus == 2.0


def test_nom_fat_supprime_sans_premier_caractere():
    b = bilan({**PARFAIT, "Q2": {"Docs/_.pdf": "intact", "_.docx": "partiel"}})
    assert b.resultats[1].statut == "juste"


def test_premier_caractere_exige_sans_l_option():
    assert not notation.meme_chemin("Docs/_.pdf", "Docs/a.pdf")
    assert not notation.meme_chemin("Autre/_.pdf", "Docs/a.pdf", premier_caractere_libre=True)


def test_etat_ecrit_librement():
    assert notation.etat("Métadonnées seules") == "metadonnees_seules"
    assert notation.etat("metadonnees-seules") == "metadonnees_seules"


def test_cles_en_trop_penalisees():
    b = bilan({**PARFAIT, "Q5": ["clients/a.csv", "clients/b.csv", "clients/c.csv"]})
    assert b.resultats[4].obtenus == 1.5  # (2 justes - 0,5) / 2 attendues × 2 points


def test_date_tolerance_et_fuseau():
    assert bilan({**PARFAIT, "Q3": "2026-04-03T00:47:11+01:00"}).resultats[2].statut == "juste"
    r = bilan({**PARFAIT, "Q3": "2026-04-02T23:47:13Z"}).resultats[2]
    assert r.statut == "faux" and "3 s" in r.detail


def test_ordre_tout_ou_rien():
    assert bilan({**PARFAIT, "Q6": ["A", "C", "B"]}).resultats[5].obtenus == 0


def test_reponse_absente_ou_illisible():
    reponses = dict(PARFAIT)
    del reponses["Q1"]
    reponses["Q2"] = "intact"
    b = bilan(reponses)
    assert b.resultats[0].statut == "sans_reponse"
    assert b.resultats[1].statut == "illisible"


def test_note_humaine_bornee():
    with pytest.raises(ValueError):
        bilan(PARFAIT, {"Q7": 7})


def test_reponses_d_un_autre_scenario_refusees():
    with pytest.raises(ValueError):
        notation.noter(SCENARIO, VERITE, {"scenario": "autre", "reponses": PARFAIT})
