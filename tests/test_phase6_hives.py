"""Phase 6 : parseur du registre contre de vrais hives (regipy de bout en bout).

Ces hives sont bâtis par hivex (scripts/make_registry_hives.py), donc ces tests
ne tournent que là où hivex est installé — en CI sous Linux. Ils éprouvent la
navigation regipy (résolution de CurrentControlSet, parcours USBSTOR, chaînes de
sous-clés, valeur par défaut, SAM), que les tests d'octets purs ne couvrent pas.
"""

from __future__ import annotations

import pytest

from argus.forensics import registre as r
from conftest import needs_registry

pytestmark = needs_registry


def _subjects(arts):
    return {a.subject: a for a in arts}


def test_windows_version(hives):
    out, truth = hives
    arts = _subjects(r.windows_version(r.open_hive(str(out / "SOFTWARE"))))
    assert arts["CurrentVersion\\ProductName"].value == truth["systeme"]["ProductName"]
    assert arts["CurrentVersion\\CurrentBuild"].value == truth["systeme"]["CurrentBuild"]
    assert arts["CurrentVersion\\RegisteredOwner"].value == truth["systeme"]["RegisteredOwner"]
    assert arts["CurrentVersion\\InstallDate"].ts_ns == truth["systeme"]["InstallDate"] * 1_000_000_000


def test_poste(hives):
    out, truth = hives
    arts = _subjects(r.poste(r.open_hive(str(out / "SYSTEM"))))
    assert arts["ComputerName"].value == truth["poste"]["ComputerName"]
    assert arts["TimeZoneInformation"].value == truth["poste"]["TimeZoneKeyName"]


def test_usb(hives):
    out, truth = hives
    arts = r.usb(r.open_hive(str(out / "SYSTEM")))
    subject = f"{truth['usb']['classe']}\\{truth['usb']['serie']}"
    assert all(a.subject == subject and a.label == truth["usb"]["friendly"] for a in arts)
    par_nature = {a.ts_kind: a.ts_ns for a in arts}
    assert par_nature["premiere_connexion"] == truth["usb"]["premiere_ns"]
    assert par_nature["derniere_connexion"] == truth["usb"]["derniere_ns"]


def test_userassist(hives):
    out, truth = hives
    [art] = r.userassist(r.open_hive(str(out / "NTUSER.DAT")))
    assert art.subject == truth["userassist"]["programme"]  # ROT13 décodé
    assert art.ts_ns == truth["userassist"]["derniere_ns"]
    assert art.detail["executions"] == truth["userassist"]["executions"]


def test_profils(hives):
    out, truth = hives
    [art] = r.profils(r.open_hive(str(out / "SOFTWARE")))
    assert art.subject == "paul" and art.value == truth["profil"]["sid"]


def test_comptes_sam(hives):
    out, truth = hives
    [art] = r.comptes_sam(r.open_hive(str(out / "SAM")))
    assert art.subject == truth["compte"]["nom"]  # nom lu dans la structure V
    assert art.ts_ns == truth["compte"]["derniere_ns"]
    assert art.detail["rid"] == truth["compte"]["rid"]
