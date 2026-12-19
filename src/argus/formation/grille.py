"""Grille du correcteur (EF-76) : notes critère par critère des questions ouvertes.

La grille publique est formation/grille-rapport.md ; un test vérifie que les critères d'ici y
figurent. Chaque point retiré est motivé, et la feuille de notes est liée à un rendu précis par son
empreinte : elle ne peut pas être appliquée à un autre candidat par erreur.

Ce module ne lit ni n'écrit aucun fichier.
"""

from __future__ import annotations

FORMAT_NOTES = "argus-df-notes/1"

# (identifiant, intitulé) ; chaque critère vaut 1 point, par pas de 0,5.
RAPPORT = (
    ("integrite", "Intégrité"),
    ("methode", "Méthode reproductible"),
    ("faits", "Faits établis"),
    ("hypotheses", "Faits et hypothèses séparés"),
    ("limites", "Limites"),
    ("signature", "Signature et vérification"),
)
OUVERTE = (
    ("juste_verifiable", "La réponse est juste et vérifiable"),
    ("etablit", "Elle dit ce que la trace établit"),
    ("n_etablit_pas", "Elle dit ce que la trace n'établit pas"),
)
NOTES_POSSIBLES = (0, 0.5, 1)


def criteres(question: dict) -> tuple[tuple[str, str], ...]:
    """Critères d'une question humaine : le rapport (C5) ou une question ouverte (C6)."""
    grille = RAPPORT if question["bloc"] == "C5" else OUVERTE
    if question["points"] != len(grille):
        raise ValueError(f"{question['id']} : {question['points']} points, la grille en compte {len(grille)}")
    return grille


def _humaines(scenario: dict) -> list[dict]:
    return [q for q in scenario["questions"] if q["type"] == "humain"]


def feuille(scenario: dict, candidat: str, rendu_sha256: str) -> dict:
    """Feuille de notes vierge, à remplir par le correcteur."""
    return {
        "format": FORMAT_NOTES,
        "scenario": scenario["id"],
        "candidat": candidat,
        "rendu_sha256": rendu_sha256,
        "mode_d_emploi": "points : 0, 0.5 ou 1 par critère ; motif obligatoire pour tout point retiré, le candidat le reçoit. "
        "nul : motif qui annule toute la question (rapport qui contredit les réponses), sinon vide.",
        "questions": {
            q["id"]: {
                "intitule": q["intitule"],
                "nul": "",
                "criteres": {cid: {"critere": nom, "points": None, "motif": ""} for cid, nom in criteres(q)},
            }
            for q in _humaines(scenario)
        },
    }


def _noter_question(q: dict, saisie: dict) -> tuple[float | None, dict]:
    attendus = [cid for cid, _ in criteres(q)]
    lignes = saisie.get("criteres")
    if not isinstance(lignes, dict) or list(sorted(lignes)) != sorted(attendus):
        raise ValueError(f"{q['id']} : critères attendus : {', '.join(attendus)}")
    nul = saisie.get("nul", "")
    if not isinstance(nul, str):
        raise ValueError(f"{q['id']} : « nul » doit être un texte (le motif) ou rester vide")
    detail = {"nul": nul.strip(), "criteres": {}}
    for cid in attendus:
        ligne = lignes[cid]
        points, motif = (ligne.get("points"), ligne.get("motif") or "") if isinstance(ligne, dict) else (None, None)
        if not isinstance(motif, str) or isinstance(points, bool) or points not in (None, *NOTES_POSSIBLES):
            raise ValueError(f"{q['id']}, {cid} : points 0, 0.5 ou 1 attendus, et un motif en texte")
        if points is not None and points < 1 and not motif.strip() and not nul.strip():
            raise ValueError(f"{q['id']}, {cid} : point retiré sans motif")
        detail["criteres"][cid] = {"points": points, "motif": motif.strip()}
    if nul.strip():
        return 0.0, detail
    notes = [x["points"] for x in detail["criteres"].values()]
    if all(n is None for n in notes):
        return None, detail
    if None in notes:
        manque = [cid for cid in attendus if detail["criteres"][cid]["points"] is None]
        raise ValueError(f"{q['id']} : notation incomplète, critère(s) sans note : {', '.join(manque)}")
    return float(sum(notes)), detail


def lire(scenario: dict, notes: dict, candidat: str, rendu_sha256: str) -> tuple[dict[str, float], dict]:
    """Points par question et détail motivé. Une question sans aucune note reste en attente.

    ValueError si la feuille vise un autre rendu, ou si elle est incomplète ou mal remplie."""
    if notes.get("scenario") != scenario["id"] or notes.get("candidat") != candidat or notes.get("rendu_sha256") != rendu_sha256:
        raise ValueError("cette feuille de notes a été établie pour un autre rendu")
    saisies = notes.get("questions")
    humaines = {q["id"]: q for q in _humaines(scenario)}
    if not isinstance(saisies, dict) or set(saisies) != set(humaines) or not all(isinstance(x, dict) for x in saisies.values()):
        raise ValueError(f"questions attendues dans la feuille de notes : {', '.join(humaines)}")
    points, details = {}, {}
    for qid, q in humaines.items():
        note, detail = _noter_question(q, saisies[qid])
        if note is not None:
            points[qid], details[qid] = note, detail
    return points, details
