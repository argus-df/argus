from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

# Interface graphique (EF-61) : tests sans écran, avec les polices embarquées de ReportLab (mêmes sur les deux OS).
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QT_QPA_FONTDIR", str(Path(importlib.util.find_spec("reportlab").origin).parent / "fonts"))

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "tests" / "data"


def _load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _load_generator():
    return _load_script("make_fat16_image")


@pytest.fixture(scope="session")
def fat16(tmp_path_factory) -> tuple[Path, dict]:
    """Image FAT16 générée à la volée, avec sa vérité terrain."""
    out = tmp_path_factory.mktemp("images")
    _load_generator().main(out)
    truth = json.loads((out / "fat16.truth.json").read_text(encoding="utf-8"))
    return out / "fat16.raw", truth


@pytest.fixture(scope="session")
def navigateurs(tmp_path_factory) -> tuple[Path, dict]:
    """Bases Chrome/Edge et Firefox générées à la volée, avec leur vérité terrain."""
    out = tmp_path_factory.mktemp("navigateurs")
    _load_script("make_navigateurs").main(out)
    truth = json.loads((out / "navigateurs.truth.json").read_text(encoding="utf-8"))
    return out, truth


# Hives de registre : bâtis avec hivex en CI (étape « Hives de registre » du job
# reference-images), livrés avec le corpus sous tests/data/disks/hives/, puis lus
# par regipy (pur Python) partout — Windows compris. Là où ils manquent, on peut les
# bâtir à la volée si hivex est présent (Linux) ; sinon les tests sont ignorés.
HIVES = DATA / "disks" / "hives"
HAS_HIVES = (HIVES / "hives.truth.json").is_file()
HAS_HIVEX = importlib.util.find_spec("hivex") is not None
needs_registry = pytest.mark.skipif(
    not (HAS_HIVES or HAS_HIVEX),
    reason="hives de registre absents et hivex indisponible (bâtis en CI sous Linux)",
)


@pytest.fixture(scope="session")
def hives(tmp_path_factory) -> tuple[Path, dict]:
    """Hives SOFTWARE/SYSTEM/SAM/NTUSER.DAT et leur vérité terrain.

    Livrés avec le corpus s'ils existent ; sinon bâtis à la volée avec hivex.
    """
    if HAS_HIVES:
        return HIVES, json.loads((HIVES / "hives.truth.json").read_text(encoding="utf-8"))
    out = tmp_path_factory.mktemp("hives")
    truth = _load_script("make_registry_hives").build(out)
    return out, truth


def ewf_images() -> list[Path]:
    return sorted((DATA / "ewf").glob("*.E01"))


# --- Phase 1 : espace ARGUS initialisé avec une équipe type --------------------

ADMIN_PW = "admin-motdepasse-1"
KEY_PP = "phrase-de-passe-cle-1"
USER_PW = "utilisateur-mdp-01"
CASE = "CASE-2026-001"


class Workspace:
    def __init__(self, home: Path):
        from argus.config import resolve_paths
        from argus.core import db as dbmod

        self.paths = resolve_paths(home)
        self.db = dbmod.open_db(self.paths.db)

    def actor(self, username: str):
        from argus.services import accounts

        return accounts.actor_from_token(self.db, accounts.login(self.db, username, ADMIN_PW if username == "admin" else USER_PW))


@pytest.fixture
def workspace(tmp_path) -> Workspace:
    """Admin, un opérateur, un technicien, deux experts affectés à CASE ; un technicien non affecté."""
    from argus.services import accounts, cases, habilitations, setup

    setup.initialize(resolve_home(tmp_path), "admin", "Administrateur", ADMIN_PW, KEY_PP)
    ws = Workspace(tmp_path / "home")
    admin = ws.actor("admin")
    team = [("ope", 1), ("tech", 2), ("expert", 3), ("expert2", 3), ("outsider", 2)]
    for username, level in team:
        accounts.create_user(ws.db, admin, username, username.capitalize(), level, USER_PW)
    cases.create_case(ws.db, admin, CASE, "Fraude bancaire", "DSC", "Réquisition 42/2026")
    for username in ("ope", "tech", "expert", "expert2"):
        cases.assign(ws.db, admin, CASE, username)
    # Les deux experts sont habilités pour l'acquisition (garde-fou certification, phase 8).
    for username in ("expert", "expert2"):
        habilitations.grant(ws.db, admin, username, "acquisition", "Attestation de test ISO 27037")
    yield ws
    ws.db.close()
    ws.db.get_bind().dispose()


def resolve_home(tmp_path: Path):
    from argus.config import resolve_paths

    return resolve_paths(tmp_path / "home")


# --- Phase 2 : disques de référence produits en CI (scripts/make_disk_images.sh) --

DISKS = DATA / "disks"
HAS_DISKS = (DISKS / "corpus.json").is_file()
needs_disks = pytest.mark.skipif(not HAS_DISKS, reason="disques de référence absents (produits en CI sous Linux)")


def corpus() -> dict:
    return json.loads((DISKS / "corpus.json").read_text(encoding="utf-8"))


def reference_partitions() -> list[tuple[str, int]]:
    """(image, secteur de début) de chaque partition allouée selon mmls."""
    found = []
    for mmls in sorted(DISKS.glob("*.mmls.txt")) if HAS_DISKS else []:
        for start in (int(p.name.split(".p")[1].split(".")[0]) for p in DISKS.glob(f"{mmls.name[:-9]}.p*.fls.txt")):
            found.append((mmls.name[:-9], start))
    return sorted(found)
