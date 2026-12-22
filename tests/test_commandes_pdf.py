"""Aide-mémoire PDF des commandes : complet, et chaque exemple accepté par la CLI."""

import importlib.util
import shlex
import sys
from pathlib import Path

import pytest
import typer
from pypdf import PdfReader

from argus.cli.main import app

RACINE = Path(__file__).parents[1]
_spec = importlib.util.spec_from_file_location("make_commandes_pdf", RACINE / "scripts" / "make_commandes_pdf.py")
mod = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = mod  # requis par dataclasses
_spec.loader.exec_module(mod)


@pytest.mark.parametrize("c", mod.commandes(), ids=lambda c: c.nom)
def test_exemple_accepte_par_la_cli(c):
    mots = shlex.split(c.exemple)
    assert mots[0] == "argus-df"
    noms = c.nom.split(" ")
    assert mots[1 : 1 + len(noms)] == noms
    commande = typer.main.get_command(app)
    for n in noms:
        commande = commande.commands[n]
    par_option = {o: p for p in commande.params if p.param_type_name == "option" for o in p.opts}
    positionnels, vues, reste = 0, set(), mots[1 + len(noms) :]
    while reste:
        mot = reste.pop(0)
        if mot.startswith("--"):
            assert mot in par_option, f"option inconnue : {mot}"
            vues.add(mot)
            if not par_option[mot].is_flag:
                assert reste and not reste.pop(0).startswith("--")
        else:
            positionnels += 1
    arguments = [p for p in commande.params if p.param_type_name == "argument"]
    assert sum(p.required for p in arguments) <= positionnels <= len(arguments)
    assert {p.opts[0] for p in commande.params if p.param_type_name == "option" and p.required} <= vues


def test_pdf_a_jour(tmp_path):
    """Le PDF versionné dit la même chose que celui que la CLI actuelle produit."""
    neuf = tmp_path / "commandes.pdf"
    assert mod.generer(neuf) == len(mod.COMMANDES)

    def texte(pdf):
        return [" ".join(page.extract_text().split()) for page in PdfReader(pdf).pages]

    attendu = texte(neuf)
    assert texte(RACINE / "docs" / "ARGUS-DF-commandes.pdf") == attendu, "relancer scripts/make_commandes_pdf.py"
    assert all(c in " ".join(attendu) for c in mod.COMMANDES)
