"""Paquet d'exercice (EF-70), mode exercice (EF-71) et correction automatique (EF-75).

Le parcours complet sur les trois scénarios, par la CLI et sur chaque système, est fait en CI
par scripts/exercice_bout_en_bout.py ; ici, les règles, sur un paquet minimal.
"""

from __future__ import annotations

import copy
import json

import pytest
from test_formation_notation import PARFAIT, SCENARIO, VERITE

from argus.core.errors import IntegrityFailure, NotFound, PermissionDenied, ValidationError
from argus.formation import notation, paquet
from argus.services import audit_service, exercise

FULL = copy.deepcopy(SCENARIO) | {"titre": "Exercice de test", "niveau": 1, "blocs": ["C1", "C3", "C4", "C5"],
                                   "dossier": {"numero": "CASE-2026-900", "intitule": "Test", "scelle": "S-900"}}  # fmt: skip
FULL["questions"][0]["cle"] = {"nom": "image_sha256"}


@pytest.fixture
def pkg(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "enonce.md").write_text("# Énoncé\n", encoding="utf-8")
    (src / "test.raw").write_bytes(b"\x00" * 4096 + b"image d'exercice")
    key = paquet.nouvelle_cle()
    paquet.empaqueter(FULL, VERITE, src / "enonce.md", [src / "test.raw"], tmp_path / "paquet", key)
    return tmp_path / "paquet", paquet.cle_en_texte(key)


def answers(tmp_path, reponses: dict, scenario: str = "test", name: str = "reponses.json"):
    f = tmp_path / name
    f.write_text(json.dumps({"scenario": scenario, "candidat": "X", "reponses": reponses}), encoding="utf-8")
    return f


# --- paquet ----------------------------------------------------------------------------------------


def test_le_manifeste_ne_revele_pas_la_verite(pkg):
    d, _ = pkg
    manifeste = (d / "exercice.json").read_text(encoding="utf-8")
    m = json.loads(manifeste)
    assert m["scenario"]["questions"][3] == {"id": "Q4", "bloc": "C3", "points": 2, "type": "choix",
                                             "intitule": "x", "choix": ["oui", "non"]}  # fmt: skip
    for secret in ("eliminatoire_si", "cle", "image_sha256", "attendu", "Docs/a.pdf", "2026-04-02"):
        assert secret not in manifeste
    chiffre = (d / "verite.chiffree").read_bytes()
    assert b"attendu" not in chiffre and b"Docs/a.pdf" not in chiffre


def test_dechiffrement_avec_la_bonne_cle(pkg):
    d, key = pkg
    contenu = paquet.dechiffrer(paquet.ouvrir(d), paquet.lire_cle(key))
    assert contenu == json.loads(json.dumps({"scenario": FULL, "verite": VERITE}))


def test_cle_lue_avec_souplesse_et_mauvaise_cle_refusee(pkg):
    d, key = pkg
    p = paquet.ouvrir(d)
    souple = "  " + key.lower().replace("-", " ") + "\r\n"
    assert paquet.lire_cle(souple) == paquet.lire_cle(key)
    with pytest.raises(ValidationError, match="Clé de correction refusée"):
        paquet.dechiffrer(p, paquet.nouvelle_cle())
    with pytest.raises(ValidationError, match="illisible"):
        paquet.lire_cle("ARGUS-CLE-ABCD")


def test_image_ou_enonce_modifies_detectes(pkg):
    d, _ = pkg
    img = d / "remise" / "test.raw"
    img.write_bytes(img.read_bytes()[:-1] + b"!")
    with pytest.raises(IntegrityFailure, match="remise/test.raw modifié"):
        paquet.ouvrir(d)


def test_manifeste_retouche_rend_la_verite_indechiffrable(pkg):
    """Un barème ou une question changés dans le manifeste : la vérité ne se déchiffre plus."""
    d, key = pkg
    m = json.loads((d / "exercice.json").read_text(encoding="utf-8"))
    m["scenario"]["questions"][0]["points"] = 20
    (d / "exercice.json").write_text(json.dumps(m), encoding="utf-8")
    with pytest.raises(ValidationError, match="Clé de correction refusée"):
        paquet.dechiffrer(paquet.ouvrir(d), paquet.lire_cle(key))


def test_paquet_absent_ou_d_un_autre_format(tmp_path, pkg):
    with pytest.raises(NotFound):
        paquet.ouvrir(tmp_path / "rien")
    d, _ = pkg
    m = json.loads((d / "exercice.json").read_text(encoding="utf-8"))
    (d / "exercice.json").write_text(json.dumps(m | {"format": "autre/9"}), encoding="utf-8")
    with pytest.raises(ValidationError, match="non pris en charge"):
        paquet.ouvrir(d)


def test_modele_de_reponses():
    modele = paquet.modele_reponses(paquet.partie_publique(FULL))
    assert modele["scenario"] == "test" and "Q7" not in modele["reponses"]
    assert modele["reponses"]["Q4"] == "<oui | non>"


# --- mode exercice ---------------------------------------------------------------------------------


def test_soumettre_puis_corriger(workspace, pkg, tmp_path):
    d, key = pkg
    ope = workspace.actor("ope")  # L1 : le mode exercice est ouvert à tout compte
    exercise.open_exercise(workspace.db, ope, d)
    sub = exercise.submit(workspace.db, ope, workspace.paths, d, answers(tmp_path, PARFAIT))
    assert sub.number == 1 and sub.unanswered == ()
    c = exercise.grade(workspace.db, ope, workspace.paths, d, key)
    direct = notation.noter(FULL, VERITE, {"scenario": "test", "reponses": PARFAIT})
    assert c.document["verdict"] == direct.verdict == "en_attente_correction_humaine"
    assert c.document["blocs"] == direct.blocs()
    assert c.document["blocs"]["C5"]["valide"] is None and c.document["blocs"]["C1"]["valide"] is True
    with_notes = exercise.grade(workspace.db, ope, workspace.paths, d, key, human_notes={"Q7": 5})
    assert with_notes.document["verdict"] == "reussite"


def test_correction_identique_a_chaque_execution(workspace, pkg, tmp_path):
    d, key = pkg
    ope = workspace.actor("ope")
    exercise.submit(workspace.db, ope, workspace.paths, d, answers(tmp_path, PARFAIT))
    first = exercise.grade(workspace.db, ope, workspace.paths, d, key).to_json()
    assert exercise.grade(workspace.db, ope, workspace.paths, d, key).to_json() == first
    assert str(tmp_path) not in first and "\\\\" not in first  # aucun chemin local


def test_soumissions_numerotees_et_choisies(workspace, pkg, tmp_path):
    d, key = pkg
    ope = workspace.actor("ope")
    faux = dict(PARFAIT, Q2={"Docs/a.pdf": "intact", "b.docx": "intact"})
    exercise.submit(workspace.db, ope, workspace.paths, d, answers(tmp_path, faux, name="a.json"))
    sub2 = exercise.submit(workspace.db, ope, workspace.paths, d, answers(tmp_path, PARFAIT, name="b.json"))
    assert sub2.number == 2
    assert exercise.grade(workspace.db, ope, workspace.paths, d, key).document["verdict"] == "en_attente_correction_humaine"
    first = exercise.grade(workspace.db, ope, workspace.paths, d, key, number=1)
    assert first.document["verdict"] == "echec_eliminatoire"
    # Les soumissions sont propres à chaque compte.
    with pytest.raises(NotFound, match="Aucune soumission"):
        exercise.grade(workspace.db, workspace.actor("tech"), workspace.paths, d, key)


def test_soumission_modifiee_apres_depot_refusee(workspace, pkg, tmp_path):
    d, key = pkg
    ope = workspace.actor("ope")
    sub = exercise.submit(workspace.db, ope, workspace.paths, d, answers(tmp_path, dict(PARFAIT, Q4="oui")))
    sub.path.write_text(sub.path.read_text(encoding="utf-8").replace('"oui"', '"non"'), encoding="utf-8")
    with pytest.raises(IntegrityFailure, match="modifiée depuis son dépôt"):
        exercise.grade(workspace.db, ope, workspace.paths, d, key)


def test_reponses_mal_formees_refusees(workspace, pkg, tmp_path):
    d, _ = pkg
    ope = workspace.actor("ope")
    cases = [
        (answers(tmp_path, PARFAIT, scenario="autre", name="1.json"), "pas sur 'test'"),
        (answers(tmp_path, dict(PARFAIT, Q99="x"), name="2.json"), "inconnue"),
        (answers(tmp_path, dict(PARFAIT, Q7="mon rapport"), name="3.json"), "dans le rapport"),
    ]
    bad = tmp_path / "bad.json"
    bad.write_text("{pas du json", encoding="utf-8")
    cases.append((bad, "illisible"))
    for f, msg in cases:
        with pytest.raises(ValidationError, match=msg):
            exercise.submit(workspace.db, ope, workspace.paths, d, f)
    partial = exercise.submit(workspace.db, ope, workspace.paths, d, answers(tmp_path, {"Q1": "ab" * 32}))
    assert partial.number == 1 and partial.unanswered == ("Q2", "Q3", "Q4", "Q5", "Q6")


def test_journal_et_authentification(workspace, pkg, tmp_path):
    d, key = pkg
    with pytest.raises(PermissionDenied):
        exercise.open_exercise(workspace.db, None, d)
    ope = workspace.actor("ope")
    sub = exercise.submit(workspace.db, ope, workspace.paths, d, answers(tmp_path, PARFAIT))
    with pytest.raises(ValidationError):
        exercise.grade(workspace.db, ope, workspace.paths, d, paquet.cle_en_texte(paquet.nouvelle_cle()))
    exercise.grade(workspace.db, ope, workspace.paths, d, key)
    admin = workspace.actor("admin")
    entries = [e for e in audit_service.log(workspace.db, admin) if e.action.startswith("exercise.")]
    assert [(e.action, e.outcome) for e in entries] == [
        ("exercise.open", "refuse"), ("exercise.submit", "ok"), ("exercise.grade", "echec"), ("exercise.grade", "ok")
    ]  # fmt: skip
    assert json.loads(entries[1].params)["sha256"] == sub.sha256
    assert audit_service.verify(workspace.db, admin, workspace.paths).ok
