"""Contrôle du paquet avant publication (scripts/verifier_paquet.py) : ce qu'il accepte et refuse."""

import importlib.util
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location("verifier_paquet", Path(__file__).parents[1] / "scripts" / "verifier_paquet.py")
vp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vp)

INFO = "argus_df-1.0.dist-info"
CODE = {"argus/__init__.py": b'__version__ = "1.0"\n', "argus/migrations/versions/0001.py": b"pass\n"}

COMMANDES = b"[console_scripts]\nargus-df = a:b\n\n[gui_scripts]\nargus-df-gui = a:b\n"


def paquet(entetes="License-Expression: MIT\n", ajout_w=None, ajout_s=None):
    w = {**CODE, f"{INFO}/METADATA": f"Metadata-Version: 2.4\nName: argus-df\nVersion: 1.0\n{entetes}\n".encode(),
         f"{INFO}/licenses/LICENSE": b"texte", f"{INFO}/entry_points.txt": COMMANDES, **(ajout_w or {})}  # fmt: skip
    s = {f"argus_df-1.0/src/{n}": c for n, c in CODE.items()} | {"argus_df-1.0/PKG-INFO": b""} | (ajout_s or {})
    return w, s


def test_paquet_publiable():
    assert vp.defauts(*paquet(), "1.0") == []


@pytest.mark.parametrize(
    ("kwargs", "version", "motif"),
    [
        ({"entetes": f"License-Expression: MIT\nClassifier: {vp.VERROU}\n"}, "1.0", "verrou"),
        ({"entetes": ""}, "1.0", "licence absente"),
        ({}, "1.1", "version demandée"),
        ({"ajout_s": {"argus_df-1.0/tests/data/x.json": b""}}, None, "fichier inattendu"),
        ({"ajout_w": {"argus/.env": b""}}, None, "fichier inattendu"),
        ({"ajout_w": {f"{INFO}/entry_points.txt": COMMANDES + b"argus = a:b\n"}}, None, "commandes installées"),
        ({"ajout_w": {"argus/x.py": b"pass"}}, None, "pas le même code"),
        ({"ajout_w": {"argus/__init__.py": b'__version__ = "2"'}}, None, "version différente"),
        ({"ajout_w": {"argus/k.py": b"-----BEGIN " + b"PRIVATE KEY-----"}}, None, "secret probable"),
    ],
)
def test_paquet_refuse(kwargs, version, motif):
    assert any(motif in d for d in vp.defauts(*paquet(**kwargs), version))
