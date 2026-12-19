"""Variantes à graine secrète (EF-72), session d'examen (EF-73), rendu signé et vérifié (EF-74).

Le critère de passage de l'étape 3 (20 variantes construites, résolues et corrigées juste ; fraudes
détectées) est vérifié en CI, avec de vraies images, par scripts/examen_bout_en_bout.py ; ici,
les règles, sur les scénarios réels pour les variantes et sur un paquet minimal pour l'examen.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from datetime import timedelta
from pathlib import Path

import pytest
from conftest import KEY_PP
from test_formation_exercice import FULL, answers
from test_formation_notation import PARFAIT, VERITE

from argus.core import clock, security
from argus.core.errors import IntegrityFailure, NotFound, ValidationError
from argus.formation import notation, paquet, variante
from argus.services import audit_service, exam, exercise

SCENARIOS = Path(__file__).resolve().parents[1] / "formation" / "scenarios"
SECRET = bytes(range(32))


def base(sid: str) -> tuple[dict, str]:
    d = SCENARIOS / sid
    return json.loads((d / "scenario.json").read_text(encoding="utf-8")), (d / "enonce.md").read_text(encoding="utf-8")


def tirer(sid: str, candidat: str, secret: bytes = SECRET) -> tuple[dict, str]:
    s, e = base(sid)
    return variante.deriver(s, e, variante.graine(secret, sid, candidat))


# --- variantes (EF-72) -----------------------------------------------------------------------------


@pytest.mark.parametrize("sid", ["s1-cle-usb", "s2-poste-comptable", "s3-serveur-web"])
def test_variante_garde_la_grille_et_change_le_sujet(sid):
    s, _ = base(sid)
    a, ea = tirer(sid, "C-001")
    assert tirer(sid, "C-001") == (a, ea)  # même graine, même sujet
    grille = [(q["id"], q["bloc"], q["points"], q["type"]) for q in s["questions"]]
    for c in ("C-001", "C-002", "C-003"):
        v, e = tirer(sid, c)
        assert [(q["id"], q["bloc"], q["points"], q["type"]) for q in v["questions"]] == grille
        assert "variantes" not in v and v["variante"].startswith("V-") and v["graine_contenus"].endswith(v["variante"])
        chemins = {f["chemin"] for f in v["fichiers"]}
        for q in v["questions"]:  # les clés de vérité désignent des fichiers de la variante
            if "chemin" in q.get("cle", {}):
                assert q["cle"]["chemin"] in chemins
            assert q["intitule"] in e or q["type"] == "humain" or q["intitule"].split(" (")[0] in e
        options = s["variantes"].get("sorts", {})
        assert sum(f["sort"] == "ecrase" for f in v["fichiers"]) >= s["variantes"].get("ecrases_min", 0)
        assert len(v["fichiers"]) == len(s["fichiers"])
        for f0, f in zip(s["fichiers"], v["fichiers"]):
            assert f["sort"] in options.get(f0["chemin"], [f0["sort"]])
    assert len({tirer(sid, c)[0]["variante"] for c in ("C-001", "C-002", "C-003")}) == 3


def test_variantes_s1_coherentes():
    v, e = tirer("s1-cle-usb", "C-004")
    jpg = next(f for f in v["fichiers"] if f["contenu"]["type"] == "jpeg")
    exif = jpg["contenu"]["exif"]["datetime_original"]
    assert exif.replace(":", "-", 2).replace(" ", "T") + "Z" == jpg["mtime"]  # même décalage partout
    assert Path(jpg["chemin"]).name in e  # l'énoncé nomme la photo de la variante
    assert int(jpg["mtime"][-3:-1]) % 2 == 1  # parité gardée (FAT) : 11:20:31 décalé d'un nombre pair de secondes


def test_variantes_s2_compte_et_classement_coherents():
    for c in ("C-001", "C-002", "C-003", "C-004"):
        v, e = tirer("s2-poste-comptable", c)
        compte = next(q for q in v["questions"] if q["id"] == "Q1")["cle"]["valeur"]
        assert all(f["chemin"].startswith(f"Users/{compte}/") for f in v["fichiers"])
        assert f"\\Users\\{compte}\\" in v["corbeille"][0]["chemin_origine"]
        q7 = next(q for q in v["questions"] if q["id"] == "Q7")
        assert q7["intitule"] in e
        evs = q7["cle"]["evenements"]
        for lettre, ev in evs.items():  # chaque lettre de l'intitulé désigne l'événement de la clé
            libelle = q7["intitule"].split(f" {lettre} ", 1)[1].split(" ;")[0].rstrip(".")
            cible = Path(ev["mtime"]).name if "mtime" in ev else "fournisseurs_fictifs.docx"
            assert libelle.endswith(cible)
    def evenement_a(c: str) -> str:
        q7 = next(q for q in tirer("s2-poste-comptable", c)[0]["questions"] if q["id"] == "Q7")
        ev = q7["cle"]["evenements"]["A"]
        return Path(ev["mtime"]).name if "mtime" in ev else "corbeille"

    lettres = {evenement_a(c) for c in ("C-001", "C-002", "C-003", "C-004", "C-005")}
    assert len(lettres) > 1  # la lettre A ne désigne pas toujours le même événement


def test_variantes_s3_journal_et_enonce_decales_ensemble():
    v, e = tirer("s3-serveur-web", "C-001")
    s, _ = base("s3-serveur-web")
    jours = int(re.search(r"\[(\d{2})/May/", v["fichiers"][3]["contenu"]["attaque"][0]).group(1)) - 14
    assert f"nuit du {13 + jours} au {14 + jours} mai 2026" in e
    ip = v["fichiers"][3]["contenu"]["attaque"][0].split()[0]
    assert ip in next(f for f in v["fichiers"] if f["chemin"].endswith(".bash_history"))["contenu"]["texte"]
    assert s["fichiers"][3]["contenu"]["attaque"][0] not in json.dumps(v)


def test_graine_secrete():
    sid = "s1-cle-usb"
    assert variante.graine(SECRET, sid, "C-001") != variante.graine(SECRET, sid, "C-002")
    assert variante.graine(SECRET, sid, "C-001") != variante.graine(SECRET, "s2-poste-comptable", "C-001")
    autre = variante.nouveau_secret()
    assert tirer(sid, "C-001", autre)[0]["variante"] != tirer(sid, "C-001")[0]["variante"]
    texte = variante.secret_en_texte(SECRET)
    assert texte.startswith("ARGUS-GRAINE-") and variante.lire_secret(" " + texte.lower() + "\n") == SECRET
    with pytest.raises(ValidationError, match="Secret des variantes illisible"):
        variante.lire_secret("ARGUS-GRAINE-ABCD")


def test_decalage_des_dates():
    texte = ("2026-04-30T23:50:00Z ; [30/Apr/2026:23:50:00 +0000] ; 2026:04:30 23:50:00 ; 2026-04-30 ; "
             "le 30 avril ; du 30 au 2 mai 2026 ; au 1er mai ; CASE-2026-101 ; F-2026-033 ; 31/03")  # fmt: skip
    out = variante.decaler(texte, 2, 600, 2026)
    assert out == ("2026-05-03T00:00:00Z ; [03/May/2026:00:00:00 +0000] ; 2026:05:03 00:00:00 ; 2026-05-02 ; "
                   "le 2 mai ; du 2 au 4 mai 2026 ; au 3 mai ; CASE-2026-101 ; F-2026-033 ; 31/03")  # fmt: skip
    assert variante.decaler("du 13 au 14 mai 2026", -14, 0, 2026) == "du 29 au 30 avril 2026"
    assert variante.decaler("du 13 au 14 mai 2026", -13, 0, 2026) == "du 30 avril au 1er mai 2026"


def test_scenario_sans_variantes_ou_intitule_mal_forme():
    s, e = base("s2-poste-comptable")
    with pytest.raises(ValueError, match="pas de section"):
        variante.deriver({k: v for k, v in s.items() if k != "variantes"}, e, b"g")
    q7 = next(q for q in s["questions"] if q["id"] == "Q7")
    q7["intitule"] = "Classez A, B, C et D."
    with pytest.raises(ValueError, match="Q7"):
        variante.deriver(s, e, b"g")


# --- session d'examen et rendu (EF-73, EF-74) ------------------------------------------------------


def sujet(tmp_path: Path, candidat: str = "C-2026-001", duree: int = 480, nom: str = "sujet") -> tuple[Path, str]:
    src = tmp_path / f"src-{nom}"
    src.mkdir()
    (src / "enonce.md").write_text("# Énoncé\n", encoding="utf-8")
    (src / "test.raw").write_bytes(b"\x00" * 4096 + candidat.encode())
    key = paquet.nouvelle_cle()
    s = FULL | {"variante": f"V-{nom.upper()}"}
    paquet.empaqueter(s, VERITE, src / "enonce.md", [src / "test.raw"], tmp_path / nom, key,
                      {"candidat": candidat, "duree_min": duree})  # fmt: skip
    return tmp_path / nom, paquet.cle_en_texte(key)


@pytest.fixture
def rendu(workspace, tmp_path):
    """Session complète d'un candidat (compte L1) : ouverture, rendu scellé avec une pièce."""
    d, key = sujet(tmp_path)
    ope = workspace.actor("ope")
    s = exam.start(workspace.db, ope, workspace.paths, d)
    piece = tmp_path / "rapport.pdf"
    piece.write_bytes(b"%PDF-1.4 rapport du candidat")
    r = exam.finish(workspace.db, ope, workspace.paths, d, answers(tmp_path, PARFAIT), tmp_path / "rendu", KEY_PP, [piece])
    return d, key, s, r


def temoins(s, r, **kw) -> dict:
    return {"code_debut": s.code_debut, "code_fin": r.code_fin, "recu_debut": s.debut, "recu_fin": r.manifeste["fin"]} | kw


def test_examen_complet(workspace, rendu):
    d, key, s, r = rendu
    assert s.candidat == "C-2026-001" and s.compte == "ope" and s.duree_min == 480 and len(s.code_debut) == 24
    assert set(r.manifeste["fichiers"]) == {"constatations.json", "rapport/rapport.pdf", "journal.json"}
    assert not r.hors_delai and r.sans_reponse == ()
    etat = exam.status(workspace.db, workspace.actor("ope"), d)
    assert etat.fin == r.manifeste["fin"] and etat.code_fin == r.code_fin

    expert = workspace.actor("expert")  # l'examinateur, sur son propre poste en pratique
    v = exam.verify(workspace.db, expert, r.dossier, d, **temoins(s, r))
    assert v.ok, v.problemes
    assert any("Signature Ed25519 valide" in c for c in v.controles)
    assert any("Code de fin conforme" in c for c in v.controles)
    c = exam.grade(workspace.db, expert, r.dossier, d, key, **temoins(s, r))
    direct = notation.noter(FULL, VERITE, {"scenario": "test", "reponses": PARFAIT})
    assert c.document["blocs"] == direct.blocs() and c.document["verdict"] == direct.verdict
    assert c.document["examen"]["candidat"] == "C-2026-001" and c.document["examen"]["variante"] == "V-SUJET"
    assert exam.grade(workspace.db, expert, r.dossier, d, key, **temoins(s, r)).to_json() == c.to_json()
    assert audit_service.verify(workspace.db, expert, workspace.paths).ok


def test_sans_codes_ni_heures_le_rendu_passe_avec_avertissements(workspace, rendu):
    d, _, _, r = rendu
    v = exam.verify_rendu(r.dossier, paquet.ouvrir(d))
    assert v.ok
    assert sum("non fourni" in a for a in v.avertissements) == 4


def test_session_unique_compte_unique(workspace, tmp_path):
    d, _ = sujet(tmp_path)
    ope, tech = workspace.actor("ope"), workspace.actor("tech")
    with pytest.raises(NotFound, match="Aucune session"):
        exam.finish(workspace.db, ope, workspace.paths, d, answers(tmp_path, PARFAIT), tmp_path / "r0", KEY_PP)
    exam.start(workspace.db, ope, workspace.paths, d)
    with pytest.raises(ValidationError, match="déjà été ouverte"):
        exam.start(workspace.db, tech, workspace.paths, d)
    with pytest.raises(ValidationError, match="seul peut la terminer"):
        exam.finish(workspace.db, tech, workspace.paths, d, answers(tmp_path, PARFAIT), tmp_path / "r1", KEY_PP)
    with pytest.raises(ValidationError, match="Phrase de passe"):
        exam.finish(workspace.db, ope, workspace.paths, d, answers(tmp_path, PARFAIT), tmp_path / "r2", "mauvaise-phrase-1")
    exam.finish(workspace.db, ope, workspace.paths, d, answers(tmp_path, PARFAIT), tmp_path / "r3", KEY_PP)
    with pytest.raises(ValidationError, match="déjà terminée"):
        exam.finish(workspace.db, ope, workspace.paths, d, answers(tmp_path, PARFAIT), tmp_path / "r4", KEY_PP)


def test_exercice_et_examen_ne_se_confondent_pas(workspace, tmp_path):
    ope = workspace.actor("ope")
    src = tmp_path / "src"
    src.mkdir()
    (src / "enonce.md").write_text("x", encoding="utf-8")
    (src / "i.raw").write_bytes(b"i")
    paquet.empaqueter(FULL, VERITE, src / "enonce.md", [src / "i.raw"], tmp_path / "exo", paquet.nouvelle_cle())
    with pytest.raises(ValidationError, match="pas un sujet d'examen"):
        exam.start(workspace.db, ope, workspace.paths, tmp_path / "exo")
    d, _ = sujet(tmp_path)
    with pytest.raises(ValidationError, match="sujet d'examen"):
        exercise.submit(workspace.db, ope, workspace.paths, d, answers(tmp_path, PARFAIT))
    with pytest.raises(ValidationError, match="identifiant du candidat"):
        paquet.empaqueter(FULL, VERITE, src / "enonce.md", [src / "i.raw"], tmp_path / "x", paquet.nouvelle_cle(),
                          {"candidat": " ", "duree_min": 60})  # fmt: skip


def test_examen_du_sujet_retouche_indechiffrable(tmp_path):
    """La durée et le candidat sont authentifiés comme les questions."""
    d, key = sujet(tmp_path)
    m = json.loads((d / "exercice.json").read_text(encoding="utf-8"))
    m["examen"]["duree_min"] = 9999
    (d / "exercice.json").write_text(json.dumps(m), encoding="utf-8")
    with pytest.raises(ValidationError, match="Clé de correction refusée"):
        paquet.dechiffrer(paquet.ouvrir(d), paquet.lire_cle(key))


def test_hors_delai(workspace, tmp_path, monkeypatch):
    d, _ = sujet(tmp_path, duree=60)
    ope = workspace.actor("ope")
    s = exam.start(workspace.db, ope, workspace.paths, d)
    debut = exam.instant(s.debut)
    monkeypatch.setattr(clock, "now", lambda: debut + timedelta(minutes=75))
    r = exam.finish(workspace.db, ope, workspace.paths, d, answers(tmp_path, PARFAIT), tmp_path / "rendu", KEY_PP)
    assert r.hors_delai
    v = exam.verify_rendu(r.dossier, paquet.ouvrir(d), **temoins(s, r))
    assert any("hors délai : 75 min utilisées pour 60" in p for p in v.problemes)


def test_fraudes_detectees(workspace, rendu, tmp_path):
    d, key, s, r = rendu
    p = paquet.ouvrir(d)

    def probleme(motif: str, **kw) -> None:
        v = exam.verify_rendu(r.dossier, p, **temoins(s, r, **kw))
        assert any(motif in x for x in v.problemes), v.problemes

    f = r.dossier / "constatations.json"
    original = f.read_bytes()
    f.write_bytes(original.replace(b'"X"', b'"Y"'))
    probleme("constatations.json modifié après le scellement")
    with pytest.raises(IntegrityFailure, match="ne sera pas corrigé"):
        exam.grade(workspace.db, workspace.actor("expert"), r.dossier, d, key)
    f.write_bytes(original)

    (r.dossier / "rapport" / "annexe.txt").write_text("après coup", encoding="utf-8")
    probleme("fichier ajouté au rendu après le scellement")
    (r.dossier / "rapport" / "annexe.txt").unlink()

    probleme("Code de début différent", code_debut="0000-0000-0000-0000-0000")
    probleme("écart de 120 min", recu_fin=clock.iso(exam.instant(r.manifeste["fin"]) + timedelta(hours=2)))
    autre, _ = sujet(tmp_path, candidat="C-2026-002", nom="autre")
    v = exam.verify_rendu(r.dossier, paquet.ouvrir(autre), **temoins(s, r))
    assert any("ne porte pas sur ce sujet" in x for x in v.problemes)
    assert exam.verify_rendu(r.dossier, p, **temoins(s, r)).ok  # tout remis en état


def test_journal_retouche_et_rendu_resigne(workspace, rendu):
    d, _, s, r = rendu
    p = paquet.ouvrir(d)
    j = r.dossier / "journal.json"
    original = j.read_bytes()
    data = json.loads(original)
    data["entrees"][1]["detail"] = "autre chose"
    j.write_text(json.dumps(data), encoding="utf-8")
    v = exam.verify_rendu(r.dossier, p, **temoins(s, r))
    assert any("Journal exporté altéré : entrée 2 : contenu modifié" in x for x in v.problemes)
    j.write_bytes(original)

    # Le candidat garde sa clé : il change sa réponse, recalcule et signe de nouveau. Tout est
    # cohérent... sauf le code de fin déjà transmis au surveillant.
    f = r.dossier / "constatations.json"
    f.write_bytes(f.read_bytes().replace(b'"X"', b'"Y"'))
    m = json.loads((r.dossier / "rendu.json").read_text(encoding="utf-8"))
    m["fichiers"]["constatations.json"] = paquet.sha256_fichier(f)
    raw = (json.dumps(m, indent=1, ensure_ascii=False) + "\n").encode("utf-8")
    (r.dossier / "rendu.json").write_bytes(raw)
    h = hashlib.sha256(raw).hexdigest()
    cle = security.load_private_key(workspace.paths.private_key, KEY_PP)
    sceau = json.loads((r.dossier / "sceau.json").read_text(encoding="utf-8"))
    sceau.update(rendu_sha256=h, signature=cle.sign(exam.sceller_message(h)).hex())
    (r.dossier / "sceau.json").write_text(json.dumps(sceau), encoding="utf-8")
    assert exam.verify_rendu(r.dossier, p).ok
    v = exam.verify_rendu(r.dossier, p, **temoins(s, r))
    assert v.problemes == ["Code de fin différent de celui reçu par le surveillant : le rendu n'est pas celui annoncé."]


def test_signature_et_manifeste(workspace, rendu):
    d, _, _, r = rendu
    p = paquet.ouvrir(d)
    sc = r.dossier / "sceau.json"
    sceau = json.loads(sc.read_text(encoding="utf-8"))
    sceau["signature"] = "00" * 64
    sc.write_text(json.dumps(sceau), encoding="utf-8")
    assert "Signature du rendu invalide." in exam.verify_rendu(r.dossier, p).problemes
    m = r.dossier / "rendu.json"
    m.write_bytes(m.read_bytes().replace(b'"hors_delai": false', b'"hors_delai": true'))
    assert any("rendu.json modifié après sa signature" in x for x in exam.verify_rendu(r.dossier, p).problemes)
    (r.dossier / "sceau.json").unlink()
    assert "sceau.json absent du rendu." in exam.verify_rendu(r.dossier, p).problemes


def test_rendu_dans_un_dossier_neuf(workspace, tmp_path):
    d, _ = sujet(tmp_path)
    ope = workspace.actor("ope")
    exam.start(workspace.db, ope, workspace.paths, d)
    occupe = tmp_path / "occupe"
    occupe.mkdir()
    (occupe / "x").write_text("x", encoding="utf-8")
    with pytest.raises(ValidationError, match="n'est pas vide"):
        exam.finish(workspace.db, ope, workspace.paths, d, answers(tmp_path, PARFAIT), occupe, KEY_PP)
    with pytest.raises(ValidationError, match="pas sur"):
        exam.finish(workspace.db, ope, workspace.paths, d, answers(tmp_path, PARFAIT, scenario="autre"), tmp_path / "r", KEY_PP)


# --- rendu hostile : le candidat maîtrise chaque octet et garde sa clé ------------------------------


def resigner(workspace, dossier: Path, manifeste: dict) -> None:
    raw = json.dumps(manifeste).encode("utf-8")
    (dossier / "rendu.json").write_bytes(raw)
    h = hashlib.sha256(raw).hexdigest()
    cle = security.load_private_key(workspace.paths.private_key, KEY_PP)
    sceau = {"format": exam.FORMAT_SCEAU, "rendu_sha256": h, "signature": cle.sign(exam.sceller_message(h)).hex(),
             "cle_publique": security.public_raw_hex(cle.public_key())}  # fmt: skip
    (dossier / "sceau.json").write_text(json.dumps(sceau), encoding="utf-8")


def chemins(valeur, prefixe=()):
    yield prefixe
    enfants = valeur.items() if isinstance(valeur, dict) else enumerate(valeur[:1]) if isinstance(valeur, list) else ()
    for k, x in enfants:
        yield from chemins(x, (*prefixe, k))


def alterer(doc, chemin, valeur):
    if not chemin:
        return valeur
    doc = copy.deepcopy(doc)
    cible = doc
    for k in chemin[:-1]:
        cible = cible[k]
    if valeur is ABSENT:
        del cible[chemin[-1]]
    else:
        cible[chemin[-1]] = valeur
    return doc


ABSENT = object()


def test_rendu_mal_forme_est_refuse_sans_planter(workspace, rendu, monkeypatch):
    """Chaque champ, remplacé par chaque type inattendu puis signé de nouveau, donne un refus écrit
    par un contrôle précis, jamais une exception ni le filet de verify_rendu."""
    d, _, _, r = rendu
    p = paquet.ouvrir(d)
    cle = security.load_private_key(workspace.paths.private_key, KEY_PP)
    monkeypatch.setattr(security, "load_private_key", lambda *_: cle)  # une seule dérivation de clé
    noms = ("rendu.json", "sceau.json", "journal.json", "constatations.json")
    origine = {n: (r.dossier / n).read_bytes() for n in noms}
    libres = {("rendu.json", "hors_delai"), ("rendu.json", "reseau"), ("rendu.json", "sans_reponse"), ("constatations.json", "candidat")}
    essais = 0
    for nom in noms:
        doc = json.loads(origine[nom])
        for chemin in chemins(doc):
            for valeur in (None, 1, "x", [], {}, ABSENT):
                if valeur is ABSENT and not chemin:
                    continue
                mauvais = alterer(doc, chemin, valeur)
                if mauvais == doc:
                    continue
                for n, octets in origine.items():
                    (r.dossier / n).write_bytes(octets)
                if nom == "rendu.json":
                    resigner(workspace, r.dossier, mauvais)
                else:
                    (r.dossier / nom).write_text(json.dumps(mauvais), encoding="utf-8")
                    if nom != "sceau.json":
                        m = json.loads(origine["rendu.json"])
                        m["fichiers"][nom] = paquet.sha256_fichier(r.dossier / nom)
                        resigner(workspace, r.dossier, m)
                v = exam.verify_rendu(r.dossier, p)
                essais += 1
                assert not any("contrôle interrompu" in x for x in v.problemes), (nom, chemin, valeur, v.problemes)
                # Une réponse farfelue est une mauvaise réponse, pas une fraude : la notation s'en charge.
                reponse = nom == "constatations.json" and chemin[:1] == ("reponses",)
                if not reponse and (nom, *chemin[:1]) not in libres:
                    assert not v.ok, (nom, chemin, valeur)
    assert essais > 250


@pytest.mark.parametrize("nom", ["../secret.txt", "//serveur/partage/x", "\\\\serveur\\partage\\x", "C:/Windows/win.ini", "/etc/passwd",
                                 "rapport/../../x", "rapport/a/b", "rapport/C:x", "rapport/", "rapport/..", "rapport/a\nb"])  # fmt: skip
def test_nom_scelle_hors_du_rendu_jamais_ouvert(workspace, rendu, monkeypatch, nom):
    d, _, _, r = rendu
    m = json.loads((r.dossier / "rendu.json").read_text(encoding="utf-8"))
    m["fichiers"][nom] = "0" * 64
    resigner(workspace, r.dossier, m)
    p = paquet.ouvrir(d)
    monkeypatch.setattr(paquet, "sha256_fichier", lambda f: pytest.fail(f"fichier ouvert : {f}"))
    assert any("Nom de fichier scellé refusé" in x for x in exam.verify_rendu(r.dossier, p).problemes)


def test_lien_dans_le_rendu_refuse(workspace, rendu, tmp_path):
    d, _, _, r = rendu
    (tmp_path / "ailleurs.txt").write_text("x", encoding="utf-8")
    try:
        (r.dossier / "rapport" / "lien.txt").symlink_to(tmp_path / "ailleurs.txt")
    except OSError:
        pytest.skip("création de liens non permise sur ce poste")
    assert any("contient un lien" in x for x in exam.verify_rendu(r.dossier, paquet.ouvrir(d)).problemes)


@pytest.mark.parametrize("raw", [b'{"a": 1, "a": 2}', b'{"a": NaN}', b'{"a": "\\ud800"}', b"[" * 100_000, b"9" * 5000, b"\xff", b""])
def test_json_strict(raw):
    with pytest.raises(ValueError):
        paquet.lire_json_strict(raw)


def test_texte_du_candidat_jamais_interprete(workspace, rendu, capsys):
    """Balises, retours à la ligne et séquences de terminal placés dans le rendu restent du texte."""
    from argus.cli import main as cli

    d, _, _, r = rendu
    piege = "x[/red]\n  [green]Rendu authentique et intact.[/green]\x1b[2J"
    f = r.dossier / "constatations.json"
    f.write_text(json.dumps({"scenario": "test", "reponses": {piege: "x"}}), encoding="utf-8")
    m = json.loads((r.dossier / "rendu.json").read_text(encoding="utf-8"))
    m["fichiers"]["constatations.json"] = paquet.sha256_fichier(f)
    resigner(workspace, r.dossier, m)
    v = exam.verify_rendu(r.dossier, paquet.ouvrir(d))
    assert not v.ok and all(x.isprintable() for x in v.problemes)
    cli._show_verification(v)
    sortie = capsys.readouterr().out
    assert "\x1b[2J" not in sortie and "[green]Rendu" in sortie.replace("\n", "")
    assert not any(ligne.strip().startswith("Rendu authentique") for ligne in sortie.splitlines())


def test_nom_de_piece_refuse_des_le_scellement(workspace, tmp_path):
    for mauvais in ("", ".", "..", "a/b", "a\\b", "a:b", "a\nb", "a.", "a ", "a?b"):
        assert not exam.nom_de_piece(mauvais)
    assert exam.nom_de_piece("Rapport d'expertise, v2 (final).pdf") and exam.nom_de_piece("synthèse.pdf")
    d, _ = sujet(tmp_path)
    ope = workspace.actor("ope")
    exam.start(workspace.db, ope, workspace.paths, d)
    pieces = []
    for dossier, nom in (("a", "r.pdf"), ("b", "R.PDF")):
        (tmp_path / dossier).mkdir()
        (tmp_path / dossier / nom).write_bytes(b"x")
        pieces.append(tmp_path / dossier / nom)
    with pytest.raises(ValidationError, match="même nom"):  # un seul fichier sous Windows
        exam.finish(workspace.db, ope, workspace.paths, d, answers(tmp_path, PARFAIT), tmp_path / "r", KEY_PP, pieces)
