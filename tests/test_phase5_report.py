"""Phase 5 : rapport PDF signé (contenu, signature, falsifications, habilitations, journal)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pypdf import PdfReader

from argus.core import audit
from argus.core.errors import PermissionDenied, ValidationError
from argus.core.models import Report
from argus.reporting import pdf
from argus.services import analysis, cases, evidence, recovery, report, timeline
from conftest import CASE, DISKS, KEY_PP, corpus, needs_disks


def _prepare(ws, raw, recover=True, chrono=True):
    evidence.add_evidence(ws.db, ws.actor("ope"), CASE, raw, "S-500")
    analysis.analyze(ws.db, ws.actor("tech"), CASE, "E-01")
    if recover:
        recovery.recover(ws.db, ws.actor("tech"), CASE, "E-01")
    if chrono:
        timeline.build(ws.db, ws.actor("tech"), CASE, "Africa/Dakar")


def _generate(ws, dest, who="expert", passphrase=KEY_PP):
    return report.generate(ws.db, ws.actor(who), ws.paths, CASE, dest, passphrase)


def _pdf_text(path) -> str:
    return "\n".join(page.extract_text() for page in PdfReader(path).pages)


def _tamper(path, change):
    os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    before = path.read_bytes()
    after = change(before)
    assert after != before, "la falsification doit changer le fichier"
    path.write_bytes(after)


# --- Établissement ---------------------------------------------------------------------------


def test_report_files_are_signed_readonly_and_journaled(workspace, fat16, tmp_path):
    _prepare(workspace, fat16[0])
    result = _generate(workspace, tmp_path / "rapports")
    names = [p.name for p in (result.pdf_path, result.json_path, result.signature_path)]
    assert names == [f"{CASE}-R001.pdf", f"{CASE}-R001.json", f"{CASE}-R001.sig.json"]
    for p in (result.pdf_path, result.json_path, result.signature_path):
        assert not os.access(p, os.W_OK), f"{p.name} doit être en lecture seule"
    assert result.pdf_path.read_bytes().startswith(b"%PDF-")

    r = result.report
    assert (r.status, r.label) == ("signe", f"{CASE}-R001")
    pdf_sha = hashlib.sha256(result.pdf_path.read_bytes()).hexdigest()
    json_sha = hashlib.sha256(result.json_path.read_bytes()).hexdigest()
    assert (r.pdf_sha256, r.json_sha256) == (pdf_sha, json_sha)

    # EF-51 : empreintes et signature inscrites au journal, dont la chaîne reste intègre.
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome, last.actor, last.case_number) == ("report.generate", "ok", "expert", CASE)
    params = json.loads(last.params)
    assert (params["sha256_pdf"], params["sha256_json"], params["signature"]) == (pdf_sha, json_sha, r.signature)
    assert params["numero"] == r.label and audit.verify_chain(workspace.db).ok

    manifest = json.loads(result.signature_path.read_text(encoding="utf-8"))
    assert manifest["fichiers"]["pdf"] == {"nom": result.pdf_path.name, "sha256": pdf_sha, "taille": result.pdf_path.stat().st_size}
    assert (manifest["algorithme"], manifest["signe_par"], manifest["dossier"]) == ("Ed25519", "expert", CASE)

    # Le rapport suivant du dossier prend le numéro suivant, sans rien écraser.
    second = _generate(workspace, tmp_path / "rapports", who="expert2")
    assert second.report.label == f"{CASE}-R002"
    assert [x.label for x in report.list_reports(workspace.db, workspace.actor("tech"), CASE)] == [f"{CASE}-R001", f"{CASE}-R002"]


def test_report_content_covers_ef50_and_ef52(workspace, fat16, tmp_path):
    raw, truth = fat16
    _prepare(workspace, raw)
    result = _generate(workspace, tmp_path)
    data = json.loads(result.json_path.read_text(encoding="utf-8"))
    assert data["format"] == "argus-rapport-v1"
    assert list(data) == sorted(data)  # ordre stable
    image_sha = hashlib.sha256(raw.read_bytes()).hexdigest()

    # Dossier, preuves et empreintes.
    assert (data["dossier"]["numero"], data["dossier"]["reference"]) == (CASE, "Réquisition 42/2026")
    assert {m["identifiant"] for m in data["dossier"]["equipe"]} == {"ope", "tech", "expert", "expert2"}
    [p] = data["preuves"]
    assert (p["label"], p["scelle"], p["sha256"], p["taille"]) == ("E-01", "S-500", image_sha, raw.stat().st_size)

    # Outils et versions.
    tools = {t["nom"]: t["version"] for t in data["outils"]}
    assert {"ARGUS DF", "The Sleuth Kit", "pytsk3", "libewf (pyewf)", "Python", "ReportLab"} <= set(tools)

    # Résultats : analyse, récupération, chronologie.
    [res] = data["resultats"]
    a = res["analyse"]
    assert a["concordance"] is True and a["sha256_verifie"] == image_sha
    assert [(x["systeme"], x["heure_locale"]) for x in a["partitions"]] == [("FAT16", True)]
    secret = next(f for f in truth["files"] if f["deleted"])
    [deleted] = res["recuperation"]["supprimes"]
    assert (deleted["chemin"], deleted["etat"], deleted["sha256"]) == ("/_ECRET.DOC", "intact", secret["sha256"])
    chrono = data["chronologie"]
    assert chrono["fuseau"] == "Africa/Dakar" and chrono["evenements"] > 0
    assert {f["chemin"] for f in chrono["faits"]} == {"/_ECRET.DOC (supprimé)"}

    # Limites et erreurs de lecture.
    assert len(data["limites"]) >= 5 and data["erreurs_de_lecture"] == [{"preuve": "E-01", "erreurs": []}]

    # EF-52 : de quoi relancer à l'identique.
    steps = data["reproduction"]["etapes"]
    assert [s["commande"].splitlines()[-1] for s in steps] == [
        f"argus-df evidence analyze {CASE} E-01",
        f"argus-df evidence recover {CASE} E-01",
        f"argus-df timeline build {CASE} --tz Africa/Dakar --fuseau-source Africa/Dakar",
    ]
    assert steps[0]["parametres"]["SHA-256 de l'image"] == image_sha
    assert steps[0]["parametres"]["The Sleuth Kit"] == tools["The Sleuth Kit"]

    # Opérations issues du journal : toutes celles du dossier, dans l'ordre.
    ops = [(o["acteur"], o["action"], o["resultat"]) for o in data["journal"]["operations"]]
    assert ("ope", "evidence.add", "ok") in ops and ("tech", "timeline.build", "ok") in ops
    assert [o["seq"] for o in data["journal"]["operations"]] == sorted(o["seq"] for o in data["journal"]["operations"])
    assert data["journal"]["problemes"] == []

    # Le PDF présente les mêmes données.
    text = _pdf_text(result.pdf_path)
    for needle in (
        "Rapport d'expertise numérique", CASE, "1. Preuves et empreintes", "2. Outils et versions", "3. Résultats",
        "4. Limites et erreurs de lecture", "5. Paramètres de reproduction", "6. Opérations issues du journal d'audit",
        image_sha, "/_ECRET.DOC", "Aucune erreur de lecture.", f"argus-df evidence recover {CASE} E-01",
        "page 1 sur", "report.generate",
    ):
        assert needle in text, needle


def test_report_without_recovery_or_timeline_says_so(workspace, fat16, tmp_path):
    _prepare(workspace, fat16[0], recover=False, chrono=False)
    result = _generate(workspace, tmp_path)
    data = json.loads(result.json_path.read_text(encoding="utf-8"))
    assert data["resultats"][0]["recuperation"] is None and data["chronologie"] is None
    assert len(data["reproduction"]["etapes"]) == 1
    text = _pdf_text(result.pdf_path)
    assert "Récupération non lancée" in text and "Chronologie non construite." in text


def test_rendering_is_deterministic_and_never_loses_characters(workspace, fat16, tmp_path):
    _prepare(workspace, fat16[0], recover=False, chrono=False)
    data = json.loads(_generate(workspace, tmp_path).json_path.read_text(encoding="utf-8"))
    assert pdf.render(data) == pdf.render(data)
    # Un caractère sans glyphe dans la police est écrit [U+XXXX] dans le PDF ; le JSON garde le texte exact.
    data["dossier"]["titre"] = "Fraude 詐欺 <b>&"
    assert pdf.safe(data["dossier"]["titre"]) == "Fraude [U+8A50][U+6B3A] &lt;b&gt;&amp;"
    assert "Fraude [U+8A50][U+6B3A] <b>&" in _pdf_text(io.BytesIO(pdf.render(data)))


def test_existing_files_are_never_overwritten(workspace, fat16, tmp_path):
    _prepare(workspace, fat16[0], recover=False, chrono=False)
    (tmp_path / f"{CASE}-R001.json").write_text("autre", encoding="utf-8")
    with pytest.raises(ValidationError, match="rien n'est écrasé"):
        _generate(workspace, tmp_path)
    assert (tmp_path / f"{CASE}-R001.json").read_text(encoding="utf-8") == "autre"
    assert not (tmp_path / f"{CASE}-R001.pdf").exists()
    assert workspace.db.query(Report).count() == 0
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome) == ("report.generate", "echec")


def test_wrong_passphrase_writes_nothing(workspace, fat16, tmp_path):
    _prepare(workspace, fat16[0], recover=False, chrono=False)
    with pytest.raises(ValidationError, match="Phrase de passe"):
        _generate(workspace, tmp_path / "rapports", passphrase="mauvaise")
    assert not (tmp_path / "rapports").exists() and workspace.db.query(Report).count() == 0
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome, last.actor) == ("report.generate", "echec", "expert")


# --- Vérification et falsifications -----------------------------------------------------------


def test_verify_accepts_an_intact_report(workspace, fat16, tmp_path):
    _prepare(workspace, fat16[0], recover=False, chrono=False)
    result = _generate(workspace, tmp_path)
    for target in (result.pdf_path, result.json_path, result.signature_path):  # n'importe lequel des trois fichiers
        v = report.verify(workspace.db, workspace.actor("ope"), workspace.paths, target)
        assert v.ok, v.problems
        assert len(v.checks) == 6
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome, last.actor, last.case_number) == ("report.verify", "ok", "ope", CASE)


@pytest.mark.parametrize(
    ("target", "change", "message"),
    [
        ("pdf", lambda b: b.replace(b"/Producer", b"/Producex", 1), "modifié"),
        ("pdf", lambda b: b + b"\n%falsifie\n", "modifié"),
        ("json", lambda b: b.replace("intact".encode(), "partiel".encode()), "modifié"),
        ("sig", lambda b: json.dumps({**json.loads(b), "signe_par": "tech"}).encode(), "Signature invalide"),
        ("sig", lambda b: b"pas du json", "illisible"),
        ("sig", lambda b: json.dumps({**json.loads(b), "fichiers": {}}).encode(), "illisible"),
    ],
)
def test_verify_detects_tampering(workspace, fat16, tmp_path, target, change, message):
    _prepare(workspace, fat16[0], recover=False, chrono=False)
    result = _generate(workspace, tmp_path)
    path = {"pdf": result.pdf_path, "json": result.json_path, "sig": result.signature_path}[target]
    _tamper(path, change)
    v = report.verify(workspace.db, workspace.actor("ope"), workspace.paths, result.pdf_path)
    assert not v.ok and any(message in p for p in v.problems), v.problems
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome) == ("report.verify", "discordance")


def test_forged_pdf_with_rewritten_hash_fails_signature(workspace, fat16, tmp_path):
    """Remplacer le PDF et réécrire son empreinte dans le fichier de signature ne suffit pas."""
    _prepare(workspace, fat16[0], recover=False, chrono=False)
    result = _generate(workspace, tmp_path)
    forged = result.pdf_path.read_bytes() + b"\n%falsifie\n"
    _tamper(result.pdf_path, lambda _: forged)
    sig = json.loads(result.signature_path.read_bytes())
    sig["fichiers"]["pdf"]["sha256"] = hashlib.sha256(forged).hexdigest()
    _tamper(result.signature_path, lambda _: json.dumps(sig).encode())
    v = report.verify(workspace.db, workspace.actor("ope"), workspace.paths, result.pdf_path)
    assert any("Signature invalide" in p for p in v.problems)
    assert any("différent de celui qu'elle a enregistré" in p for p in v.problems)
    assert any("Aucune entrée du journal" in p for p in v.problems)


def test_report_signed_by_another_key_is_rejected(workspace, fat16, tmp_path):
    _prepare(workspace, fat16[0], recover=False, chrono=False)
    result = _generate(workspace, tmp_path)
    other = Ed25519PrivateKey.generate()
    sig = json.loads(result.signature_path.read_bytes())
    from argus.core import security

    sig["cle_publique"] = security.public_raw_hex(other.public_key())
    sig["signature"] = other.sign(report.signed_message(sig)).hex()
    _tamper(result.signature_path, lambda _: json.dumps(sig).encode())
    v = report.verify(workspace.db, workspace.actor("ope"), workspace.paths, result.pdf_path)
    assert any("autre clé" in p for p in v.problems)


def test_missing_files_are_reported(workspace, fat16, tmp_path):
    _prepare(workspace, fat16[0], recover=False, chrono=False)
    result = _generate(workspace, tmp_path)
    os.chmod(result.json_path, stat.S_IWRITE | stat.S_IREAD)
    result.json_path.unlink()
    v = report.verify(workspace.db, workspace.actor("ope"), workspace.paths, result.pdf_path)
    assert any("Fichier absent" in p for p in v.problems)
    os.chmod(result.signature_path, stat.S_IWRITE | stat.S_IREAD)
    result.signature_path.unlink()
    v = report.verify(workspace.db, workspace.actor("ope"), workspace.paths, result.pdf_path)
    assert v.manifest is None and any("signature absent" in p for p in v.problems)


def test_check_files_works_offline_with_the_public_key(workspace, fat16, tmp_path):
    from argus.core import security

    _prepare(workspace, fat16[0], recover=False, chrono=False)
    result = _generate(workspace, tmp_path)
    v = report.check_files(result.pdf_path, security.load_public_key(workspace.paths.public_key))
    assert v.ok and len(v.checks) == 3


# --- Habilitations -----------------------------------------------------------------------------


@pytest.mark.parametrize("username", ["admin", "ope", "tech", "outsider", None])
def test_only_an_assigned_expert_can_generate(workspace, fat16, tmp_path, username):
    _prepare(workspace, fat16[0], recover=False, chrono=False)
    actor = workspace.actor(username) if username else None
    with pytest.raises(PermissionDenied):
        report.generate(workspace.db, actor, workspace.paths, CASE, tmp_path / "rapports", KEY_PP)
    assert not (tmp_path / "rapports").exists() and workspace.db.query(Report).count() == 0
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome) == ("report.generate", "refuse")


def test_list_and_verify_permissions(workspace, fat16, tmp_path):
    _prepare(workspace, fat16[0], recover=False, chrono=False)
    result = _generate(workspace, tmp_path)
    with pytest.raises(PermissionDenied):
        report.list_reports(workspace.db, workspace.actor("ope"), CASE)
    with pytest.raises(PermissionDenied):
        report.list_reports(workspace.db, workspace.actor("outsider"), CASE)
    with pytest.raises(PermissionDenied):
        report.verify(workspace.db, None, workspace.paths, result.pdf_path)
    assert report.verify(workspace.db, workspace.actor("outsider"), workspace.paths, result.pdf_path).ok


def test_closed_case_can_still_be_reported(workspace, fat16, tmp_path):
    _prepare(workspace, fat16[0], recover=False, chrono=False)
    approval = cases.request_close(workspace.db, workspace.actor("expert"), CASE)
    cases.approve(workspace.db, workspace.actor("expert2"), approval.id)
    result = _generate(workspace, tmp_path)
    data = json.loads(result.json_path.read_text(encoding="utf-8"))
    assert data["dossier"]["etat"] == "cloture" and data["dossier"]["clos_le"]
    assert report.verify(workspace.db, workspace.actor("ope"), workspace.paths, result.pdf_path).ok


# --- Disque de référence (CI) ------------------------------------------------------------------


@needs_disks
def test_report_on_reference_disk(workspace, tmp_path):
    _prepare(workspace, DISKS / "disk-mbr.E01")
    result = _generate(workspace, tmp_path)
    data = json.loads(result.json_path.read_text(encoding="utf-8"))
    [p] = data["preuves"]
    assert p["format"] == "ewf" and p["ewf_md5"]
    a = data["resultats"][0]["analyse"]
    assert {x["systeme"] for x in a["partitions"] if x["systeme"]} == {"FAT32", "NTFS"}
    truth = corpus()["files"]
    misleading = {"/" + path for path, f in truth.items() if not f["extension_coherente"] and not f["supprime"]}
    found = {x["chemin"] for x in a["extensions_incoherentes"]}
    assert misleading and misleading <= found
    rec = data["resultats"][0]["recuperation"]
    assert rec["corbeille"] and rec["carving"] and all(x["partition"] in (2, 3) for x in rec["supprimes"])
    assert data["chronologie"]["par_source"].get("FN", 0) > 0
    text = _pdf_text(result.pdf_path)
    assert "Corbeille Windows" in text and "Objets retrouvés par carving" in text
    assert report.verify(workspace.db, workspace.actor("ope"), workspace.paths, result.pdf_path).ok
