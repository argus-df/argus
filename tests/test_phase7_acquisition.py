"""Phase 7 : acquisition d'un support en image forensique.

Les garde-fous (mandat, double validation, niveau L3, demande approuvée, dossier
clôturé) et les empreintes de source se vérifient **partout**, sans outil ni root,
sur l'image FAT16 prise comme source-fichier. L'acquisition réelle (production du
conteneur puis revérification) exige `ewfacquire`/`dc3dd` (Linux) : ces tests sont
ignorés là où les outils manquent, et joués en intégration continue.
"""

from __future__ import annotations

import json
import os
import shutil

import pytest

from argus.core import audit, clock
from argus.core.errors import ArgusError, NotFound, PermissionDenied, ValidationError
from argus.core.hashing import hash_files
from argus.core.models import Acquisition, Evidence
from argus.forensics import acquire
from argus.services import acquisition, cases, evidence
from conftest import CASE
from pathlib import Path

HAS_EWFACQUIRE = shutil.which("ewfacquire") is not None
HAS_DC3DD = shutil.which("dc3dd") is not None
needs_ewfacquire = pytest.mark.skipif(not HAS_EWFACQUIRE, reason="ewfacquire absent (paquet ewf-tools, Linux)")
needs_dc3dd = pytest.mark.skipif(not HAS_DC3DD, reason="dc3dd absent (Linux)")


def _approved(ws, source, fmt="ewf", *, number=CASE, scelle="S-700"):
    """Une demande d'acquisition approuvée par un second expert."""
    ap = acquisition.request(
        ws.db, ws.actor("expert"), number, str(source), fmt, scelle, write_blocker="Tableau T8u"
    )
    cases.approve(ws.db, ws.actor("expert2"), ap.id)
    return ap


# --- Encapsulation des outils (sans ewfacquire/dc3dd) ------------------------------


def test_version_only_retire_le_nom_repete_et_l_horodatage():
    """Le champ outil ne doit plus répéter le nom (« dc3dd dc3dd … ») ni traîner « started at … »."""
    assert acquire._version_only("ewfacquire", "ewfacquire 20140816") == "20140816"
    assert acquire._version_only("dc3dd", "dc3dd 7.2.646 started at 2026-12-23 12:00:00") == "7.2.646"
    assert acquire._version_only("dc3dd", "7.2.646") == "7.2.646"  # déjà propre
    assert acquire._version_only("ewfacquire", "ewfacquire") == "inconnue"  # rien après le nom


def test_source_digests_et_etat_sur_fichier(fat16):
    raw, _ = fat16
    d = acquire.source_digests(raw)
    assert d.size == raw.stat().st_size
    assert len(d.md5) == 32 and len(d.sha1) == 40 and len(d.sha256) == 64 and len(d.sha512) == 128
    assert acquire.classify_source(raw) == "fichier"
    # Une source-fichier n'a pas d'état de support : relevé vide, jamais fatal.
    etat = acquire.device_state(raw)
    assert etat.model is None and etat.serial is None and etat.smart is None


# --- Nom provisoire et nettoyage d'une acquisition interrompue (sans outil) --------


def _faux_outil_present(monkeypatch):
    """Fait croire aux fonctions d'acquisition que l'outil est installé."""
    monkeypatch.setattr(acquire, "tool_available", lambda name: True)


def test_acquire_raw_renomme_le_partiel_au_succes(monkeypatch, tmp_path):
    from types import SimpleNamespace

    _faux_outil_present(monkeypatch)
    monkeypatch.setattr(acquire, "tool_version", lambda name: "7.2.646")

    def faux_run(cmd, **k):
        of = next(a.split("=", 1)[1] for a in cmd if a.startswith("of="))
        assert of.endswith(".partiel")  # dc3dd écrit d'abord sous le nom provisoire
        Path(of).write_bytes(b"image brute")
        return SimpleNamespace(returncode=0, stdout="", stderr="dc3dd 7.2.646")

    monkeypatch.setattr(acquire.subprocess, "run", faux_run)
    cible = tmp_path / "acq-CASE-1.raw"
    res = acquire.acquire_raw(tmp_path / "src.raw", cible)
    assert cible.read_bytes() == b"image brute"
    assert not (tmp_path / "acq-CASE-1.raw.partiel").exists()  # renommé, pas laissé en « .partiel »
    assert res.out_path == cible and res.segments == [cible] and res.tool == "dc3dd"


def test_acquire_raw_nettoie_le_partiel_en_cas_d_echec(monkeypatch, tmp_path):
    """dc3dd s'arrête (plus d'espace) : le fichier partiel est supprimé et rien ne bloque une relance."""
    from types import SimpleNamespace

    _faux_outil_present(monkeypatch)

    def faux_run(cmd, **k):
        of = next(a.split("=", 1)[1] for a in cmd if a.startswith("of="))
        Path(of).write_bytes(b"partiel")
        return SimpleNamespace(returncode=1, stdout="", stderr="dc3dd: No space left on device")

    monkeypatch.setattr(acquire.subprocess, "run", faux_run)
    cible = tmp_path / "acq-CASE-1.raw"
    with pytest.raises(acquire.AcquireError, match="dc3dd a échoué"):
        acquire.acquire_raw(tmp_path / "src.raw", cible)
    assert not cible.exists() and not (tmp_path / "acq-CASE-1.raw.partiel").exists()


# Segments au-delà de .EZZ : ewfacquire passe à .FAA (régression du glob « .E* »).
_SEGMENTS_EWF = ("E01", "EZZ", "FAA")


def test_acquire_ewf_renomme_tous_les_segments_au_succes(monkeypatch, tmp_path):
    from types import SimpleNamespace

    _faux_outil_present(monkeypatch)
    monkeypatch.setattr(acquire, "tool_version", lambda name: "20140816")
    # Le conteneur factice n'est pas un vrai E01 : on simule la relecture pyewf (relisible → succès).
    monkeypatch.setattr(acquire, "ewf_content_digests", lambda path: (4096, "d" * 64))

    def faux_run(cmd, **k):
        base = cmd[cmd.index("-t") + 1]
        assert base.endswith(".partiel")
        for ext in _SEGMENTS_EWF:
            Path(f"{base}.{ext}").write_bytes(ext.encode())
        return SimpleNamespace(returncode=0, stdout="ewfacquire 20140816", stderr="")

    monkeypatch.setattr(acquire.subprocess, "run", faux_run)
    base = tmp_path / "acq-CASE-1"
    res = acquire.acquire_ewf(
        tmp_path / "src.raw", base, case_number="CASE", description="d", label="E-01", examiner="exp"
    )
    for ext in _SEGMENTS_EWF:
        assert (tmp_path / f"acq-CASE-1.{ext}").read_bytes() == ext.encode()  # .FAA renommé aussi
        assert not (tmp_path / f"acq-CASE-1.partiel.{ext}").exists()
    assert res.out_path == tmp_path / "acq-CASE-1.E01"
    assert res.segments == [tmp_path / f"acq-CASE-1.{ext}" for ext in _SEGMENTS_EWF]
    assert res.tool == "ewfacquire" and res.tool_version == "20140816"
    assert res.content_size == 4096 and res.content_sha256 == "d" * 64  # empreintes du contenu relu


def test_acquire_ewf_e01_illisible_nettoie_et_leve_une_erreur(monkeypatch, tmp_path):
    """ewfacquire sort en code 0 mais produit un E01 invalide : erreur métier (pas de trace Python),
    fichiers de l'exécution nettoyés, nom définitif jamais posé (la relance n'est pas bloquée)."""
    from types import SimpleNamespace

    _faux_outil_present(monkeypatch)
    monkeypatch.setattr(acquire, "tool_version", lambda name: "20140816")

    def faux_run(cmd, **k):
        base = cmd[cmd.index("-t") + 1]
        for ext in _SEGMENTS_EWF:
            Path(f"{base}.{ext}").write_bytes(b"conteneur invalide")
        return SimpleNamespace(returncode=0, stdout="ewfacquire 20140816", stderr="")

    def relecture_echoue(path):
        raise OSError("pyewf: unable to open handle")

    monkeypatch.setattr(acquire.subprocess, "run", faux_run)
    monkeypatch.setattr(acquire, "ewf_content_digests", relecture_echoue)
    base = tmp_path / "acq-CASE-1"
    with pytest.raises(acquire.AcquireError, match="illisible"):
        acquire.acquire_ewf(
            tmp_path / "src.raw", base, case_number="CASE", description="d", label="E-01", examiner="exp"
        )
    assert not list(tmp_path.glob("acq-CASE-1.partiel.*"))  # segments de l'exécution nettoyés
    assert not (tmp_path / "acq-CASE-1.E01").exists()  # aucun nom définitif posé


def test_acquire_ewf_nettoie_tous_les_segments_en_cas_d_echec(monkeypatch, tmp_path):
    from types import SimpleNamespace

    _faux_outil_present(monkeypatch)

    def faux_run(cmd, **k):
        base = cmd[cmd.index("-t") + 1]
        for ext in _SEGMENTS_EWF:
            Path(f"{base}.{ext}").write_bytes(b"segment partiel")
        return SimpleNamespace(returncode=1, stdout="", stderr="ewfacquire: write error")

    monkeypatch.setattr(acquire.subprocess, "run", faux_run)
    base = tmp_path / "acq-CASE-1"
    with pytest.raises(acquire.AcquireError, match="ewfacquire a échoué"):
        acquire.acquire_ewf(
            tmp_path / "src.raw", base, case_number="CASE", description="d", label="E-01", examiner="exp"
        )
    assert not list(tmp_path.glob("acq-CASE-1.partiel.*"))  # tout nettoyé, .FAA compris
    assert not (tmp_path / "acq-CASE-1.E01").exists()


def test_acquire_raw_ctrl_c_nettoie_le_partiel(monkeypatch, tmp_path):
    """Ctrl+C pendant dc3dd : le fichier partiel est supprimé et l'interruption est relancée."""
    _faux_outil_present(monkeypatch)

    def faux_run(cmd, **k):
        of = next(a.split("=", 1)[1] for a in cmd if a.startswith("of="))
        Path(of).write_bytes(b"partiel interrompu")
        raise KeyboardInterrupt

    monkeypatch.setattr(acquire.subprocess, "run", faux_run)
    cible = tmp_path / "acq-CASE-1.raw"
    with pytest.raises(KeyboardInterrupt):
        acquire.acquire_raw(tmp_path / "src.raw", cible)
    assert not (tmp_path / "acq-CASE-1.raw.partiel").exists() and not cible.exists()


def test_acquire_ewf_ctrl_c_nettoie_les_partiels(monkeypatch, tmp_path):
    """Ctrl+C pendant ewfacquire : tous les segments partiels sont supprimés, interruption relancée."""
    _faux_outil_present(monkeypatch)

    def faux_run(cmd, **k):
        base = cmd[cmd.index("-t") + 1]
        for ext in _SEGMENTS_EWF:
            Path(f"{base}.{ext}").write_bytes(b"segment")
        raise KeyboardInterrupt

    monkeypatch.setattr(acquire.subprocess, "run", faux_run)
    base = tmp_path / "acq-CASE-1"
    with pytest.raises(KeyboardInterrupt):
        acquire.acquire_ewf(
            tmp_path / "src.raw", base, case_number="CASE", description="d", label="E-01", examiner="exp"
        )
    assert not list(tmp_path.glob("acq-CASE-1.partiel.*"))


@pytest.mark.skipif(os.name != "posix", reason="modes POSIX (chmod) non significatifs sous Windows")
def test_restreindre_acces_dossier_cree_en_0700_images_en_0400(tmp_path):
    """Dossier créé par ARGUS : 0700 ; image : lecture seule (0400)."""
    import stat as stat_mod

    from argus.services.acquisition import _restreindre_acces

    dest = tmp_path / "acquisitions"
    dest.mkdir()
    img = dest / "acq-CASE-1.raw"
    img.write_bytes(b"image")
    assert _restreindre_acces(dest, [img], dossier_cree=True) == []
    assert stat_mod.S_IMODE(dest.stat().st_mode) == 0o700
    assert stat_mod.S_IMODE(img.stat().st_mode) == 0o400


@pytest.mark.skipif(os.name != "posix", reason="modes POSIX (chmod) non significatifs sous Windows")
def test_restreindre_acces_ne_touche_pas_un_dossier_existant(tmp_path):
    """Dossier « --vers » existant (non créé par ARGUS) : ses droits ne sont pas modifiés."""
    import stat as stat_mod

    from argus.services.acquisition import _restreindre_acces

    dest = tmp_path / "partage"
    dest.mkdir()
    os.chmod(dest, 0o755)  # fixer le mode malgré l'umask du test
    img = dest / "acq-CASE-1.raw"
    img.write_bytes(b"image")
    assert _restreindre_acces(dest, [img], dossier_cree=False) == []
    assert stat_mod.S_IMODE(dest.stat().st_mode) == 0o755  # inchangé
    assert stat_mod.S_IMODE(img.stat().st_mode) == 0o400  # image tout de même protégée


def test_restreindre_acces_avertit_si_image_non_protegee(monkeypatch, tmp_path):
    """Si le chmod d'une image échoue, un avertissement est renvoyé (pas avalé en silence)."""
    from argus.services import acquisition as acq_service

    img = tmp_path / "acq-CASE-1.raw"
    img.write_bytes(b"image")

    def chmod_refuse(path, mode):
        raise PermissionError("Operation not permitted")

    monkeypatch.setattr(acq_service.os, "chmod", chmod_refuse)
    avert = acq_service._restreindre_acces(tmp_path, [img], dossier_cree=False)
    assert len(avert) == 1 and "acq-CASE-1.raw" in avert[0]


# --- Garde-fous (sans outil) -------------------------------------------------------


def test_request_exige_le_mandat(workspace, fat16):
    admin = workspace.actor("admin")
    cases.create_case(workspace.db, admin, "CASE-2026-404", "Sans mandat", "DSC", "")
    for u in ("expert", "expert2"):
        cases.assign(workspace.db, admin, "CASE-2026-404", u)
    with pytest.raises(ValidationError, match="référence légale"):
        acquisition.request(workspace.db, workspace.actor("expert"), "CASE-2026-404", str(fat16[0]), "ewf", "S-1")
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome) == ("acquisition.request", "echec")


def test_request_refuse_sous_l3(workspace, fat16):
    with pytest.raises(PermissionDenied):
        acquisition.request(workspace.db, workspace.actor("tech"), CASE, str(fat16[0]), "ewf", "S-1")


def test_request_refuse_format_inconnu(workspace, fat16):
    with pytest.raises(ValidationError, match="Format inconnu"):
        acquisition.request(workspace.db, workspace.actor("expert"), CASE, str(fat16[0]), "iso", "S-1")


def test_request_refuse_e01_source_non_multiple_de_512(workspace, tmp_path):
    """E01 : une source fichier non multiple de 512 serait tronquée par ewfacquire → refus (propose RAW)."""
    src = tmp_path / "source-1000300.img"
    src.write_bytes(b"\0" * 1000300)  # 1 000 300 octets : non multiple de 512
    with pytest.raises(ValidationError, match="512"):
        acquisition.request(workspace.db, workspace.actor("expert"), CASE, str(src), "ewf", "S-512")
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome) == ("acquisition.request", "echec")
    # La même source en RAW est acceptée (dc3dd n'a pas cette contrainte).
    ap = acquisition.request(workspace.db, workspace.actor("expert"), CASE, str(src), "raw", "S-512b")
    assert ap.id


def test_approbateur_doit_differer(workspace, fat16):
    ap = acquisition.request(workspace.db, workspace.actor("expert"), CASE, str(fat16[0]), "ewf", "S-1")
    with pytest.raises(ValidationError, match="autre personne"):
        cases.approve(workspace.db, workspace.actor("expert"), ap.id)


def test_run_exige_une_demande_approuvee(workspace, fat16, tmp_path):
    ap = acquisition.request(workspace.db, workspace.actor("expert"), CASE, str(fat16[0]), "ewf", "S-1")
    with pytest.raises(ValidationError, match="approuvée"):
        acquisition.run(workspace.db, workspace.actor("expert"), ap.id, tmp_path)


def test_run_refuse_d_ecraser_une_image_existante(workspace, fat16, tmp_path):
    """Garde-fou : une acquisition n'écrase jamais un fichier déjà présent (RAW et E01).

    Le refus précède tout appel d'outil : ce test tourne sans ewfacquire ni dc3dd.
    """
    raw, _ = fat16
    for fmt, suffix in (("raw", ".raw"), ("ewf", ".E01")):
        ap = _approved(workspace, raw, fmt, scelle=f"S-{fmt}")
        cible = tmp_path / f"acq-{CASE}-{ap.id}{suffix}"
        cible.write_bytes(b"contenu anterieur")
        with pytest.raises(ValidationError, match="existent déjà"):
            acquisition.run(workspace.db, workspace.actor("expert"), ap.id, tmp_path)
        assert cible.read_bytes() == b"contenu anterieur"  # intact : aucun outil n'a été lancé
        last = audit.last_entry(workspace.db)
        assert (last.action, last.outcome) == ("acquisition.run", "echec")


def test_run_signale_une_acquisition_interrompue_sans_ecraser(workspace, fat16, tmp_path):
    """Reste d'un arrêt brutal (« .partiel » seul) : run le signale comme inachevé et propose de le
    retirer, sans l'effacer d'office — message distinct du refus d'écrasement d'une image finie."""
    raw, _ = fat16
    ap = _approved(workspace, raw, "raw", scelle="S-partiel")
    dest = tmp_path / "sortie"
    dest.mkdir()
    partiel = dest / f"acq-{CASE}-{ap.id}.raw.partiel"
    partiel.write_bytes(b"acquisition interrompue")
    with pytest.raises(ValidationError, match="interrompue"):
        acquisition.run(workspace.db, workspace.actor("expert"), ap.id, dest)
    assert partiel.read_bytes() == b"acquisition interrompue"  # non effacé par ARGUS
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome) == ("acquisition.run", "echec")


def test_run_journalise_une_interruption_ctrl_c(workspace, fat16, tmp_path, monkeypatch):
    """Ctrl+C pendant l'acquisition : l'interruption est journalisée (echec) puis relancée."""
    ws, (raw, _) = workspace, fat16
    ap = _approved(ws, raw, "raw", scelle="S-ctrlc")
    _faux_outil_present(monkeypatch)

    def interrompu(*a, **k):
        raise KeyboardInterrupt

    monkeypatch.setattr(acquire, "acquire_raw", interrompu)
    with pytest.raises(KeyboardInterrupt):
        acquisition.run(ws.db, ws.actor("expert"), ap.id, tmp_path / "sortie")
    last = audit.last_entry(ws.db)
    assert (last.action, last.outcome) == ("acquisition.run", "echec")
    assert "KeyboardInterrupt" in last.detail


def test_request_refuse_dossier_cloture(workspace, fat16):
    closing = cases.request_close(workspace.db, workspace.actor("expert"), CASE)
    cases.approve(workspace.db, workspace.actor("expert2"), closing.id)
    with pytest.raises(PermissionDenied, match="clôturé"):
        acquisition.request(workspace.db, workspace.actor("expert"), CASE, str(fat16[0]), "ewf", "S-1")


def test_view_refuse_non_affecte(workspace):
    with pytest.raises(PermissionDenied):
        acquisition.list_acquisitions(workspace.db, workspace.actor("outsider"), CASE)


def test_acquire_error_est_une_erreur_metier():
    """Outil absent : plus de trace Python. AcquireError est une ArgusError (message propre, code 1)."""
    assert issubclass(acquire.AcquireError, ArgusError)
    with pytest.raises(acquire.AcquireError) as exc:
        acquire.require_tool("outil-acquisition-inexistant-xyz")
    assert exc.value.exit_code == 1


def test_request_refuse_source_inattendue(workspace, tmp_path):
    """Un dossier (ou fichier spécial) en source : refus propre dès la demande, avant l'approbateur."""
    with pytest.raises(ValidationError, match="inattendue"):
        acquisition.request(workspace.db, workspace.actor("expert"), CASE, str(tmp_path), "raw", "S-1")
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome) == ("acquisition.request", "echec")


def test_run_refuse_source_disparue(workspace, fat16, tmp_path):
    """Source présente à la demande puis disparue : run refuse proprement (NotFound), sans trace Python."""
    src = tmp_path / "copie-source.raw"
    src.write_bytes(fat16[0].read_bytes())
    ap = _approved(workspace, src, "raw", scelle="S-disp")
    src.unlink()
    with pytest.raises(NotFound, match="introuvable"):
        acquisition.run(workspace.db, workspace.actor("expert"), ap.id, tmp_path / "sortie")


def test_run_verifie_l_outil_avant_de_lire_la_source(workspace, fat16, tmp_path, monkeypatch):
    """Outil manquant : run échoue vite (AcquireError), AVANT la lecture complète de la source."""
    ws, (raw, _) = workspace, fat16
    ap = _approved(ws, raw, "raw", scelle="S-outil")
    monkeypatch.setattr(acquire, "tool_available", lambda name: False)

    def _interdit(*a, **k):
        raise AssertionError("la source a été lue avant la vérification de l'outil")

    monkeypatch.setattr(acquire, "source_digests", _interdit)
    with pytest.raises(acquire.AcquireError, match="introuvable"):
        acquisition.run(ws.db, ws.actor("expert"), ap.id, tmp_path / "sortie")


# --- Interface CLI (sans outil) ----------------------------------------------------


def test_run_signale_metadonnees_support_absentes(workspace, monkeypatch, tmp_path):
    """Périphérique bloc sans relevé hdparm/smartctl : la CLI le signale au lieu de laisser les champs vides."""
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from argus.cli.main import app
    from argus.services import acquisition as acq_service

    faux = SimpleNamespace(
        id=1, fmt="raw", source="/dev/sdb", out_path="/preuves/acq-CASE-2026-001-1.raw",
        tool="dc3dd", tool_version="7.2.646", sha256="a" * 64, sha512="b" * 128, verify_status="ok",
        write_blocker="Tableau T8u", device_model=None, device_serial=None, source_kind="bloc",
    )  # fmt: skip
    monkeypatch.setattr(acq_service, "run", lambda *a, **k: faux)
    result = CliRunner().invoke(app, ["--home", str(tmp_path / "home"), "acquisition", "run", "1"])
    assert result.exit_code == 0, result.output
    assert "non relevés" in result.output


def test_acq_dict_etiquette_les_empreintes_de_source():
    """JSON : empreintes de source bien étiquetées ; « empreintes_e01_inscrites » seulement pour l'E01."""
    from argus.cli.main import _acq_dict
    from argus.core.models import Acquisition

    raw = Acquisition(
        id=3, case_id=1, approval_id=1, actor_id=1, started_at="2026-12-24T00:00:00Z",
        status="terminee", source="/dev/sdb", source_kind="bloc", fmt="raw", argus_version="test",
        tool="dc3dd", tool_version="7.2.646", sha256="3" * 64,
        source_md5="0" * 32, source_sha1="1" * 40, source_sha256="2" * 64,
        acquired_md5="0" * 32, acquired_sha1="1" * 40,
    )  # fmt: skip
    d = _acq_dict(raw)
    assert "sha256_source_inscrit" not in d  # l'ancienne étiquette trompeuse a disparu
    assert len(d["md5_source"]) == 32 and len(d["sha1_source"]) == 40 and len(d["sha256_source"]) == 64
    # RAW : pas d'empreintes « inscrites dans un E01 » (le champ recopiait à tort celles de la source).
    assert d["empreintes_e01_inscrites"] is None

    ewf = Acquisition(
        id=4, case_id=1, approval_id=1, actor_id=1, started_at="2026-12-24T00:00:00Z",
        status="terminee", source="/dev/sdb", source_kind="bloc", fmt="ewf", argus_version="test",
        tool="ewfacquire", tool_version="20140816", sha256="3" * 64,
        source_md5="0" * 32, source_sha1="1" * 40, source_sha256="2" * 64,
        acquired_md5="a" * 32, acquired_sha1="b" * 40,
    )  # fmt: skip
    assert _acq_dict(ewf)["empreintes_e01_inscrites"] == {"md5": "a" * 32, "sha1": "b" * 40}


def test_run_discordance_sort_en_echec_integrite(workspace, monkeypatch, tmp_path):
    """Discordance source/image : la CLI sort en code 5 (IntegrityFailure) avec un message rouge en tête."""
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from argus.cli.main import app
    from argus.core.errors import IntegrityFailure
    from argus.services import acquisition as acq_service

    faux = SimpleNamespace(
        id=2, fmt="raw", source="/src.raw", out_path="/preuves/acq-CASE-2026-001-2.raw",
        tool="dc3dd", tool_version="7.2.646", sha256="a" * 64, sha512="b" * 128, verify_status="discordance",
        write_blocker="", device_model=None, device_serial=None, source_kind="fichier",
    )  # fmt: skip
    monkeypatch.setattr(acq_service, "run", lambda *a, **k: faux)
    result = CliRunner().invoke(app, ["--home", str(tmp_path / "home"), "acquisition", "run", "2"])
    assert result.exit_code == IntegrityFailure.exit_code  # 5
    assert "NON CONFORME" in result.output


def test_evidence_label_pointe_vers_la_preuve(workspace, fat16):
    """L'acquisition expose la référence de la preuve qu'elle a inscrite (E-01)."""
    ws, (raw, _) = workspace, fat16
    ev = evidence.add_evidence(ws.db, ws.actor("expert"), CASE, raw, "S-1")
    assert ev.label == "E-01"
    # Une acquisition approuvée, liée à cette preuve (sans exécuter d'outil).
    ap = acquisition.request(ws.db, ws.actor("expert"), CASE, str(raw), "ewf", "S-700")
    acq = Acquisition(
        case_id=cases.find_case(ws.db, CASE).id, approval_id=ap.id, actor_id=ws.actor("expert").user_id,
        started_at=clock.now_iso(), status="terminee", source=str(raw),
        source_kind="fichier", fmt="ewf", argus_version="test", evidence_id=ev.id,
    )
    ws.db.add(acq)
    ws.db.flush()
    assert acquisition.evidence_label(ws.db, acq) == "E-01"
    # Sans preuve liée (acquisition en échec, par exemple) : aucune référence.
    acq.evidence_id = None
    assert acquisition.evidence_label(ws.db, acq) is None


def _preuve_liee_a_une_acquisition(ws, raw, verify_status):
    """Inscrit une preuve (depuis le fichier `raw`) et lui lie une acquisition au statut donné."""
    ev = evidence.add_evidence(ws.db, ws.actor("expert"), CASE, raw, f"S-{verify_status}")
    ap = acquisition.request(ws.db, ws.actor("expert"), CASE, str(raw), "raw", f"S-{verify_status}-2")
    acq = Acquisition(
        case_id=cases.find_case(ws.db, CASE).id, approval_id=ap.id, actor_id=ws.actor("expert").user_id,
        started_at=clock.now_iso(), status="terminee", source=str(raw), source_kind="fichier",
        fmt="raw", argus_version="test", verify_status=verify_status, evidence_id=ev.id,
    )
    ws.db.add(acq)
    ws.db.flush()
    return ev


def test_verify_signale_une_acquisition_d_origine_non_conforme(workspace, fat16):
    """Preuve issue d'une discordance source/image : « intacte » (inchangée) mais signalée non conforme."""
    ws, (raw, _) = workspace, fat16
    ev = _preuve_liee_a_une_acquisition(ws, raw, "discordance")
    res = evidence.verify_evidence(ws.db, ws.actor("expert"), CASE, ev.label)
    assert len(res) == 1
    assert res[0].status == "intacte"  # le fichier n'a pas changé depuis l'acquisition
    assert res[0].source_discordante is True  # ...mais il ne reflète pas fidèlement la source
    last = audit.last_entry(ws.db)
    assert last.action == "evidence.verify" and "NON CONFORME" in last.detail


def test_verify_ne_signale_rien_pour_une_acquisition_conforme(workspace, fat16):
    ws, (raw, _) = workspace, fat16
    ev = _preuve_liee_a_une_acquisition(ws, raw, "ok")
    res = evidence.verify_evidence(ws.db, ws.actor("expert"), CASE, ev.label)
    assert res[0].status == "intacte" and res[0].source_discordante is False


# --- Acquisition réelle (ewfacquire / dc3dd) ---------------------------------------


@needs_ewfacquire
def test_acquisition_e01(workspace, fat16, tmp_path):
    raw, _ = fat16
    ap = _approved(workspace, raw, "ewf")
    acq = acquisition.run(workspace.db, workspace.actor("expert"), ap.id, tmp_path)

    assert acq.status == "terminee" and acq.verify_status == "ok"
    assert acq.source_kind == "fichier" and acq.device_model is None  # source-fichier
    # Les empreintes de la source inscrites par ewfacquire concordent avec un calcul indépendant.
    src = acquire.source_digests(raw)
    assert acq.acquired_md5 == src.md5 and acq.acquired_sha1 == src.sha1
    # Vérification par relecture du contenu : le conteneur E01 restitue exactement la source.
    from argus.forensics.image import ewf_content_digests

    assert ewf_content_digests(acq.out_path) == (src.size, src.sha256)
    # La preuve est inscrite, au format E01, et son empreinte correspond au conteneur sur disque.
    ev = workspace.db.get(Evidence, acq.evidence_id)
    assert ev is not None and ev.label == "E-01" and ev.format == "ewf" and ev.seal_number == "S-700"
    segments = [Path(s) for s in json.loads(ev.segments)]
    assert ev.sha256 == acq.sha256 == hash_files(segments).sha256
    # Journal complet : outil, empreintes entrée et sortie, bloqueur déclaré.
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome, last.evidence_label) == ("acquisition.run", "ok", "E-01")
    p = json.loads(last.params)
    assert p["tool"] == "ewfacquire" and p["source_sha256"] == src.sha256 and p["write_blocker"] == "Tableau T8u"


@needs_dc3dd
def test_acquisition_raw(workspace, fat16, tmp_path):
    raw, _ = fat16
    ap = _approved(workspace, raw, "raw")
    acq = acquisition.run(workspace.db, workspace.actor("expert"), ap.id, tmp_path)

    assert acq.status == "terminee" and acq.verify_status == "ok"
    # Image brute : identique à la source, octet pour octet (même SHA-256).
    assert acq.sha256 == acquire.source_digests(raw).sha256
    ev = workspace.db.get(Evidence, acq.evidence_id)
    assert ev is not None and ev.format == "raw" and ev.sha256 == acq.sha256
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome) == ("acquisition.run", "ok")
    assert json.loads(last.params)["tool"] == "dc3dd"
    # Droits durcis : image en lecture seule (POSIX). Le dossier n'est pas créé par ARGUS ici
    # (tmp_path préexiste), donc ses droits ne sont pas touchés — cf. tests dédiés de _restreindre_acces.
    import stat as stat_mod

    assert stat_mod.S_IMODE(Path(acq.out_path).stat().st_mode) == 0o400


@needs_ewfacquire
def test_acquisition_visible_et_non_rejouable(workspace, fat16, tmp_path):
    raw, _ = fat16
    ap = _approved(workspace, raw, "ewf")
    acquisition.run(workspace.db, workspace.actor("expert"), ap.id, tmp_path)
    # Une demande déjà exécutée ne se rejoue pas.
    with pytest.raises(ValidationError, match="déjà"):
        acquisition.run(workspace.db, workspace.actor("expert"), ap.id, tmp_path)
    # Elle est listée pour le dossier.
    rows = acquisition.list_acquisitions(workspace.db, workspace.actor("expert2"), CASE)
    assert [a.id for a in rows] == [ap.id] and rows[0].fmt == "ewf"
