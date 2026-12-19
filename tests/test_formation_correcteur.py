"""Espace du correcteur (EF-76) : feuille de notes par critère, bilan d'une promotion."""

from __future__ import annotations

import copy
import csv
import io
import json
from pathlib import Path

import pytest
from test_formation_examen import rendu, temoins  # noqa: F401  (fixture)

from argus.core.errors import IntegrityFailure, NotFound, ValidationError
from argus.formation import grille, promotion
from argus.services import exam

FORMATION = Path(__file__).resolve().parents[1] / "formation"


# --- feuille de notes ------------------------------------------------------------------------------


def test_les_criteres_sont_ceux_de_la_grille_publique():
    publique = (FORMATION / "grille-rapport.md").read_text(encoding="utf-8")
    for _, nom in grille.RAPPORT + grille.OUVERTE:
        assert f"| {nom}" in publique
    for f in (FORMATION / "scenarios").glob("*/scenario.json"):  # chaque question ouverte a sa grille
        s = json.loads(f.read_text(encoding="utf-8"))
        assert all(grille.criteres(q) for q in s["questions"] if q["type"] == "humain")


def remplir(feuille: dict, points=1, motif: str = "") -> dict:
    f = copy.deepcopy(feuille)
    for q in f["questions"].values():
        for c in q["criteres"].values():
            c.update(points=points, motif=motif)
    return f


def test_feuille_remplie_puis_corrigee(workspace, rendu, tmp_path):  # noqa: F811
    d, key, s, r = rendu
    expert = workspace.actor("expert")
    vers = tmp_path / "notes.json"
    feuille = exam.sheet(workspace.db, expert, r.dossier, d, vers)
    assert json.loads(vers.read_text(encoding="utf-8")) == feuille
    assert feuille["candidat"] == "C-2026-001" and list(feuille["questions"]) == ["Q7"]
    with pytest.raises(ValidationError, match="ne s'écrase pas"):
        exam.sheet(workspace.db, expert, r.dossier, d, vers)

    def corriger(notes):
        return exam.grade(workspace.db, expert, r.dossier, d, key, notes, **temoins(s, r)).document

    assert corriger(feuille)["verdict"] == "en_attente_correction_humaine"  # vierge : rien n'est noté
    doc = corriger(remplir(feuille))
    assert doc["verdict"] == "reussite" and doc["notes_humaines"] == {"Q7": 6.0}

    partielle = remplir(feuille)
    partielle["questions"]["Q7"]["criteres"]["limites"].update(points=0.5, motif="Limites génériques.")
    doc = corriger(partielle)
    assert doc["notes_humaines"] == {"Q7": 5.5}
    assert doc["grille"]["Q7"]["criteres"]["limites"] == {"points": 0.5, "motif": "Limites génériques."}

    nulle = remplir(feuille)
    nulle["questions"]["Q7"]["nul"] = "Le rapport dit intact un fichier classé partiel."
    assert corriger(nulle)["notes_humaines"] == {"Q7": 0.0} and corriger(nulle)["verdict"] == "echec"
    assert corriger({"Q7": 5})["notes_humaines"] == {"Q7": 5}  # forme simple toujours admise


@pytest.mark.parametrize("change, motif", [
    (lambda f: f.update(rendu_sha256="0" * 64), "autre rendu"),
    (lambda f: f.update(candidat="C-2026-002"), "autre rendu"),
    (lambda f: f.update(format="x"), "format non pris en charge"),
    (lambda f: f["questions"].clear(), "questions attendues"),
    (lambda f: f["questions"]["Q7"]["criteres"].pop("limites"), "critères attendus"),
    (lambda f: f["questions"]["Q7"]["criteres"]["limites"].update(points=None), "sans note : limites"),
    (lambda f: f["questions"]["Q7"]["criteres"]["limites"].update(points=0), "retiré sans motif"),
    (lambda f: f["questions"]["Q7"]["criteres"]["limites"].update(points=2), "0, 0.5 ou 1"),
    (lambda f: f["questions"]["Q7"]["criteres"]["limites"].update(points=True), "0, 0.5 ou 1"),
    (lambda f: f["questions"]["Q7"]["criteres"]["limites"].update(points=[1]), "0, 0.5 ou 1"),
])  # fmt: skip
def test_feuille_mal_remplie_refusee(workspace, rendu, tmp_path, change, motif):  # noqa: F811
    d, key, s, r = rendu
    f = remplir(exam.sheet(workspace.db, workspace.actor("expert"), r.dossier, d, tmp_path / "n.json"))
    change(f)
    with pytest.raises(ValidationError, match=motif):
        exam.grade(workspace.db, workspace.actor("expert"), r.dossier, d, key, f, **temoins(s, r))


def test_pas_de_feuille_pour_un_rendu_modifie(workspace, rendu, tmp_path):  # noqa: F811
    d, _, _, r = rendu
    (r.dossier / "rapport" / "ajout.txt").write_text("x", encoding="utf-8")
    with pytest.raises(IntegrityFailure, match="pas de feuille de notes"):
        exam.sheet(workspace.db, workspace.actor("expert"), r.dossier, d, tmp_path / "n.json")
    assert not (tmp_path / "n.json").exists()


# --- bilan de promotion ----------------------------------------------------------------------------


def correction(candidat: str, c1: float, c5: float | None, minutes: int = 100, eliminatoire: bool = False) -> dict:
    """Deux questions de 10 points : Q1 (C1, automatique) et Q2 (C5, humaine)."""
    def bloc(x):
        return {"points": 10.0, "obtenus": x or 0.0, "en_attente": 0.0 if x is not None else 10.0, "valide": None if x is None else x >= 7}

    return {
        "format": "argus-df-correction/1", "scenario": "s", "verdict": "v",
        "examen": {"candidat": candidat, "variante": "V-1", "debut": "2026-12-19T08:00:00.000000Z",
                   "fin": f"2026-12-19T{8 + minutes // 60:02d}:{minutes % 60:02d}:00.000000Z", "duree_min": 120, "avertissements": []},
        "total": {"obtenus": c1 + (c5 or 0), "points": 20.0}, "blocs": {"C1": bloc(c1), "C5": bloc(c5)},
        "eliminatoires": ["Q1 : x"] if eliminatoire else [],
        "questions": [
            {"question": "Q1", "bloc": "C1", "points": 10.0, "obtenus": c1, "statut": "juste" if c1 == 10 else "partiel",
             "eliminatoire": "x" if eliminatoire else None},
            {"question": "Q2", "bloc": "C5", "points": 10.0, "obtenus": c5, "statut": "a_corriger" if c5 is None else "partiel", "eliminatoire": None},
        ],
    }  # fmt: skip


def test_bilan_calcule_a_la_main():
    docs = [correction("C-1", 10, 9, 60), correction("C-2", 10, 6, 100), correction("C-3", 10, 5, 110),
            correction("C-4", 10, 9, 115, eliminatoire=True), correction("C-5", 10, None, 90)]  # fmt: skip
    (s,) = promotion.dresser(docs)["scenarios"]
    assert s["candidats"] == 5 and s["en_attente_du_correcteur"] == 1 and s["corrections_completes"] == 4
    assert s["duree"] == {"autorisee_min": [120], "utilisee_min": {"min": 60.0, "mediane": 100.0, "max": 115.0}, "plus_de_90_pour_cent": 2}
    # C-4 est éliminé quel que soit le seuil ; C-5 n'est pas compté tant que son rapport n'est pas noté.
    assert s["seuils"] == {"50%": 3, "60%": 2, "70%": 1, "80%": 1, "90%": 1}
    assert s["blocs"]["C5"] == {"taux_moyen": 0.725, "valides": 2}
    q1, q2 = s["questions"]
    assert q1["signal"].startswith("réussie par tous") and q1["eliminatoires"] == 1 and q1["taux_moyen"] == 1
    assert q2["notees"] == 4 and q2["signal"] is None  # trop peu de notes pour un signal
    assert [r["candidat"] for r in s["resultats"]] == ["C-1", "C-2", "C-3", "C-4", "C-5"]


def test_signal_question_jamais_reussie():
    (s,) = promotion.dresser([correction(f"C-{i}", 4, 8) for i in range(5)])["scenarios"]
    assert "aucune réussite" in s["questions"][0]["signal"]


def test_csv_une_ligne_par_candidat_et_question():
    b = promotion.dresser([correction("C-1", 10, 9), correction("C-2", 5, None)])
    lignes = list(csv.DictReader(io.StringIO(promotion.en_csv(b)), delimiter=";"))
    assert len(lignes) == 4
    assert [(x["candidat"], x["question"], x["obtenus"]) for x in lignes][2:] == [("C-2", "Q1", "5"), ("C-2", "Q2", "")]


def test_service_promotion(workspace, tmp_path):
    expert = workspace.actor("expert")
    with pytest.raises(NotFound, match="Aucune correction"):
        exam.cohort(workspace.db, expert, tmp_path)
    for c in ("C-1", "C-2"):
        (tmp_path / f"{c}.json").write_text(json.dumps(correction(c, 8, 8)), encoding="utf-8")
    assert exam.cohort(workspace.db, expert, tmp_path)["scenarios"][0]["seuils"]["80%"] == 2
    (tmp_path / "double.json").write_text(json.dumps(correction("C-1", 1, 1)), encoding="utf-8")
    with pytest.raises(ValidationError, match="deux corrections pour le candidat C-1"):
        exam.cohort(workspace.db, expert, tmp_path)
    (tmp_path / "double.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValidationError, match="n'est pas une correction d'examen"):
        exam.cohort(workspace.db, expert, tmp_path)
    (tmp_path / "double.json").write_text(json.dumps({"format": "argus-df-correction/1", "examen": {"candidat": "C-9"}, "scenario": "s"}), encoding="utf-8")
    with pytest.raises(ValidationError, match="mal formée"):
        exam.cohort(workspace.db, expert, tmp_path)
