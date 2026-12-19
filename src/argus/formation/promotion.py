"""Bilan d'une promotion (EF-76) : les corrections d'un même examen mises côte à côte.

Sert au pilote (cahier des charges, 8.5, étape 4) : temps utilisés, questions trop dures ou trop
faciles, effet d'un autre seuil. Le module décrit ; il ne modifie aucune note et ne recommande
aucun seuil : avec quelques candidats, ces chiffres sont des indices, pas des preuves.

Ce module ne lit ni n'écrit aucun fichier.
"""

from __future__ import annotations

import csv
import io
from datetime import datetime
from statistics import mean, median

FORMAT_PROMOTION = "argus-df-promotion/1"
SEUILS = (0.5, 0.6, 0.7, 0.8, 0.9)
EFFECTIF_MIN = 5  # en dessous, aucun signal : un seul candidat suffirait à en déclencher un


def _minutes(examen: dict) -> float:
    debut, fin = (datetime.fromisoformat(examen[k].replace("Z", "+00:00")) for k in ("debut", "fin"))
    return round((fin - debut).total_seconds() / 60, 1)


def _admis(doc: dict, seuil: float) -> bool:
    return not doc["eliminatoires"] and all(b["obtenus"] >= seuil * b["points"] for b in doc["blocs"].values())


def _en_attente(doc: dict) -> bool:
    return any(q["obtenus"] is None for q in doc["questions"])


def _question(qid: str, lignes: list[dict], effectif: int) -> dict:
    notees = [q for q in lignes if q["obtenus"] is not None]
    taux = [q["obtenus"] / q["points"] for q in notees]
    out = {
        "question": qid,
        "bloc": lignes[0]["bloc"],
        "points": lignes[0]["points"],
        "notees": len(notees),
        "taux_moyen": round(mean(taux), 3) if taux else None,
        "reussies": sum(t == 1 for t in taux),
        "sans_reponse": sum(q["statut"] == "sans_reponse" for q in lignes),
        "illisibles": sum(q["statut"] == "illisible" for q in lignes),
        "eliminatoires": sum(bool(q.get("eliminatoire")) for q in lignes),
        "signal": None,
    }
    if len(notees) >= EFFECTIF_MIN:
        if out["reussies"] == 0:
            out["signal"] = "aucune réussite complète : relire l'intitulé et la vérité terrain"
        elif out["reussies"] == len(notees):
            out["signal"] = "réussie par tous : ne départage pas les candidats"
    if out["illisibles"] * 2 >= effectif >= EFFECTIF_MIN:
        out["signal"] = "réponses souvent illisibles : préciser la forme attendue"
    return out


def _scenario(sid: str, docs: list[dict]) -> dict:
    temps = [_minutes(d["examen"]) for d in docs]
    part = [t / d["examen"]["duree_min"] for t, d in zip(temps, docs, strict=True)]
    finis = [d for d in docs if not _en_attente(d)]
    ids = [q["question"] for q in docs[0]["questions"]]
    if any([q["question"] for q in d["questions"]] != ids for d in docs):
        raise ValueError(f"{sid} : les corrections ne portent pas sur les mêmes questions")
    return {
        "scenario": sid,
        "candidats": len(docs),
        "en_attente_du_correcteur": len(docs) - len(finis),
        "verdicts": {v: sum(d["verdict"] == v for d in docs) for v in sorted({d["verdict"] for d in docs})},
        "duree": {
            "autorisee_min": sorted({d["examen"]["duree_min"] for d in docs}),
            "utilisee_min": {"min": min(temps), "mediane": median(temps), "max": max(temps)},
            "plus_de_90_pour_cent": sum(x > 0.9 for x in part),
        },
        "blocs": {
            b: {
                "taux_moyen": round(mean(d["blocs"][b]["obtenus"] / d["blocs"][b]["points"] for d in finis), 3) if finis else None,
                "valides": sum(d["blocs"][b]["valide"] is True for d in finis),
            }
            for b in docs[0]["blocs"]
        },
        "questions": [_question(qid, [d["questions"][i] for d in docs], len(docs)) for i, qid in enumerate(ids)],
        "seuils": {f"{s:.0%}": sum(_admis(d, s) for d in finis) for s in SEUILS},
        "corrections_completes": len(finis),
        "resultats": [
            {
                "candidat": d["examen"]["candidat"],
                "variante": d["examen"]["variante"],
                "verdict": d["verdict"],
                "obtenus": d["total"]["obtenus"],
                "points": d["total"]["points"],
                "minutes": t,
                "avertissements": len(d["examen"]["avertissements"]),
                "questions": {q["question"]: q["obtenus"] for q in d["questions"]},
            }
            for d, t in sorted(zip(docs, temps, strict=True), key=lambda x: x[0]["examen"]["candidat"])
        ],
    }


def dresser(corrections: list[dict]) -> dict:
    """Bilan par scénario. ValueError si un candidat y figure deux fois pour le même scénario."""
    par_scenario: dict[str, list[dict]] = {}
    vus = set()
    for d in corrections:
        cle = (d["scenario"], d["examen"]["candidat"])
        if cle in vus:
            raise ValueError(f"deux corrections pour le candidat {cle[1]} sur {cle[0]} : n'en garder qu'une")
        vus.add(cle)
        par_scenario.setdefault(d["scenario"], []).append(d)
    return {"format": FORMAT_PROMOTION, "scenarios": [_scenario(s, docs) for s, docs in sorted(par_scenario.items())]}


def en_csv(bilan: dict) -> str:
    """Une ligne par candidat et par question : se trie et se croise dans un tableur."""
    out = io.StringIO()
    w = csv.writer(out, delimiter=";", lineterminator="\n")
    w.writerow(["scenario", "candidat", "variante", "verdict", "minutes", "question", "bloc", "obtenus", "points"])
    for s in bilan["scenarios"]:
        for r in s["resultats"]:
            for q in s["questions"]:
                note = r["questions"][q["question"]]
                w.writerow([s["scenario"], r["candidat"], r["variante"] or "", r["verdict"], r["minutes"], q["question"], q["bloc"],
                            "" if note is None else note, q["points"]])  # fmt: skip
    return out.getvalue()
