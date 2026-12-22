"""Génère des hives de registre de test (SOFTWARE, SYSTEM, SAM, NTUSER.DAT) avec hivex.

hivex (paquet Debian/Kali « python3-hivex ») n'existe que sous Linux : ce script
tourne en CI pour bâtir le corpus, et les tests qui s'appuient dessus sont ignorés
là où hivex manque (marqueur `needs_registry` de conftest). hivex n'ouvre qu'un
hive existant ; on part donc d'un REGF vide minimal écrit ici en Python pur, que
hivex peuple ensuite. La vérité terrain (hives.truth.json) est le jeu de clés écrit.

Les hives portent juste ce que lisent les parseurs de `argus.forensics.registre`,
aux chemins réels de Windows. Les structures binaires (UserAssist, SAM « V »/« F »,
FILETIME des clés USB) sont celles qu'attend le parseur — leur fidélité à l'octet
près est éprouvée à part, sans hive (test_phase6_registre).

Usage : python3 scripts/make_registry_hives.py <dossier_de_sortie>
"""

from __future__ import annotations

import codecs
import json
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

FILETIME_EPOCH = 11_644_473_600  # secondes entre 1601-01-01 et 1970-01-01

REG_SZ = 1
REG_BINARY = 3
REG_DWORD = 4

USB_PROP_GUID = "{83da6326-97a6-4088-9453-a1923f573b29}"


# --- REGF vide minimal (Python pur) : hivex refuse de créer un hive à partir de rien ---


def empty_hive(name: str = "ROOT") -> bytes:
    BIN = 0x1000
    namea = name.encode("ascii")

    nk = bytearray()
    nk += b"nk"
    nk += struct.pack("<H", 0x2C)  # drapeaux : clé racine
    nk += b"\x00" * 8  # horodatage
    nk += struct.pack("<i", 0)  # access bits / spare
    nk += struct.pack("<i", -1)  # parent
    nk += struct.pack("<i", 0)  # nb de sous-clés
    nk += struct.pack("<i", 0)  # nb de sous-clés volatiles
    nk += struct.pack("<i", -1)  # offset liste de sous-clés
    nk += struct.pack("<i", -1)  # offset liste volatile
    nk += struct.pack("<i", 0)  # nb de valeurs
    nk += struct.pack("<i", -1)  # offset liste de valeurs
    nk += struct.pack("<i", 0)  # offset sk (corrigé plus bas)
    nk += struct.pack("<i", -1)  # offset classname
    nk += b"\x00" * 20  # 5 champs « plus grande longueur »
    nk += struct.pack("<H", len(namea))  # longueur du nom
    nk += struct.pack("<H", 0)  # longueur du classname
    nk += namea

    sd = struct.pack("<BBH", 1, 0, 0x8000) + struct.pack("<IIII", 0, 0, 0, 0)  # SD auto-relatif 20 o
    sk = bytearray()
    sk += b"sk"
    sk += struct.pack("<H", 0)
    sk += struct.pack("<i", 0)  # prev (auto, corrigé)
    sk += struct.pack("<i", 0)  # next (auto, corrigé)
    sk += struct.pack("<i", 1)  # refcount
    sk += struct.pack("<i", len(sd))
    sk += sd

    def cell(body: bytes):
        size = (4 + len(body) + 7) & ~7
        pad = size - 4 - len(body)
        return struct.pack("<i", -size) + bytes(body) + b"\x00" * pad, size

    nk_cell, nk_size = cell(nk)
    nk_ofs = 0x20
    sk_ofs = nk_ofs + nk_size
    nk_cell = bytearray(nk_cell)
    struct.pack_into("<i", nk_cell, 4 + 44, sk_ofs)  # champ ofs_sk dans le corps nk
    sk = bytearray(sk)
    struct.pack_into("<i", sk, 4, sk_ofs)  # prev -> soi
    struct.pack_into("<i", sk, 8, sk_ofs)  # next -> soi
    sk_cell, sk_size = cell(bytes(sk))

    cells = bytes(nk_cell) + bytes(sk_cell)
    free_size = BIN - 0x20 - len(cells)
    free_cell = struct.pack("<i", free_size) + b"\x00" * (free_size - 4)

    hbin = bytearray()
    hbin += b"hbin"
    hbin += struct.pack("<I", 0)  # offset de ce bin
    hbin += struct.pack("<I", BIN)  # taille
    hbin += b"\x00" * 20
    hbin += cells + free_cell
    assert len(hbin) == BIN, len(hbin)

    regf = bytearray(b"\x00" * BIN)
    struct.pack_into("<4s", regf, 0, b"regf")
    struct.pack_into("<I", regf, 4, 1)  # seq1
    struct.pack_into("<I", regf, 8, 1)  # seq2
    struct.pack_into("<I", regf, 0x14, 1)  # version majeure
    struct.pack_into("<I", regf, 0x18, 5)  # version mineure (1.5)
    struct.pack_into("<I", regf, 0x1C, 0)  # type (primaire)
    struct.pack_into("<I", regf, 0x20, 1)  # format (chargement direct)
    struct.pack_into("<I", regf, 0x24, nk_ofs)  # offset de la clé racine
    struct.pack_into("<I", regf, 0x28, BIN)  # taille des données (un bin)
    struct.pack_into("<I", regf, 0x2C, 1)  # clustering
    nm = name.encode("utf-16-le")
    regf[0x30 : 0x30 + len(nm)] = nm
    csum = 0
    for i in range(0, 0x1FC, 4):
        csum ^= struct.unpack_from("<I", regf, i)[0]
    csum = 1 if csum == 0 else (0xFFFFFFFE if csum == 0xFFFFFFFF else csum)
    struct.pack_into("<I", regf, 0x1FC, csum)

    return bytes(regf) + bytes(hbin)


# --- Valeurs connues (vérité terrain) ----------------------------------------------


def ns(iso: str) -> int:
    return int(datetime.fromisoformat(iso).replace(tzinfo=timezone.utc).timestamp()) * 1_000_000_000


def filetime(ns_value: int) -> bytes:
    """ns depuis 1970 -> FILETIME 8 octets (unités de 100 ns depuis 1601, petit-boutiste)."""
    ticks = ns_value // 100 + FILETIME_EPOCH * 10_000_000
    return struct.pack("<Q", ticks)


def sz(value: str) -> bytes:
    return (value + "\0").encode("utf-16-le")


SYSTEME = {
    "ProductName": "Windows 10 Pro",
    "DisplayVersion": "22H2",
    "CurrentBuild": "19045",
    "RegisteredOwner": "Paul Martin",
    "InstallDate": 1_700_000_000,  # secondes Unix
}
POSTE = {"ComputerName": "PC-PAUL", "TimeZoneKeyName": "Romance Standard Time"}
USB = {
    "classe": "Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00",
    "serie": "4C530001250430103392",
    "friendly": "SanDisk Ultra USB Device",
    "premiere": "2026-05-20T09:30:00",
    "derniere": "2026-06-02T18:45:00",
}
USERASSIST = {
    "guid": "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}",
    "programme": r"C:\Users\paul\Downloads\aspirateur.exe",
    "executions": 4,
    "derniere": "2026-06-01T20:15:00",
}
COMPTE = {"rid": 0x3E9, "nom": "paul", "derniere": "2026-06-02T08:05:00"}  # RID 1001
PROFIL = {"sid": "S-1-5-21-1111111111-2222222222-3333333333-1001", "chemin": r"C:\Users\paul"}


def _userassist_blob() -> bytes:
    raw = bytearray(72)
    struct.pack_into("<I", raw, 4, USERASSIST["executions"])
    struct.pack_into("<Q", raw, 60, struct.unpack("<Q", filetime(ns(USERASSIST["derniere"])))[0])
    return bytes(raw)


def _sam_v(nom: str) -> bytes:
    name = nom.encode("utf-16-le")
    blob = bytearray(0xCC + len(name))
    struct.pack_into("<I", blob, 0x0C, 0)
    struct.pack_into("<I", blob, 0x10, len(name))
    blob[0xCC : 0xCC + len(name)] = name
    return bytes(blob)


def _sam_f(ns_value: int) -> bytes:
    f = bytearray(0x50)
    f[8:16] = filetime(ns_value)
    return bytes(f)


# --- Construction des hives avec hivex ---------------------------------------------


def _child(h, parent, name):
    existing = h.node_get_child(parent, name)
    return existing if existing else h.node_add_child(parent, name)


def _chain(h, parent, names):
    node = parent
    for name in names:
        node = _child(h, node, name)
    return node


def build(out_dir: Path) -> dict:
    from hivex import Hivex

    out_dir.mkdir(parents=True, exist_ok=True)

    def new_hive(filename: str) -> tuple:
        path = out_dir / filename
        path.write_bytes(empty_hive())
        return path, Hivex(str(path), write=True)

    # SOFTWARE : version de Windows + ProfileList
    _, soft = new_hive("SOFTWARE")
    cv = _chain(soft, soft.root(), ["Microsoft", "Windows NT", "CurrentVersion"])
    soft.node_set_values(
        cv,
        [{"key": k, "t": REG_SZ, "value": sz(SYSTEME[k])} for k in ("ProductName", "DisplayVersion", "CurrentBuild", "RegisteredOwner")]
        + [{"key": "InstallDate", "t": REG_DWORD, "value": struct.pack("<I", SYSTEME["InstallDate"])}],
    )
    sid = _chain(soft, cv, ["ProfileList", PROFIL["sid"]])
    soft.node_set_values(sid, [{"key": "ProfileImagePath", "t": REG_SZ, "value": sz(PROFIL["chemin"])}])
    soft.commit(None)

    # SYSTEM : Select + ControlSet001 (nom du poste, fuseau, USBSTOR)
    _, system = new_hive("SYSTEM")
    sel = _child(system, system.root(), "Select")
    system.node_set_values(sel, [{"key": "Current", "t": REG_DWORD, "value": struct.pack("<I", 1)}])
    cs = _child(system, system.root(), "ControlSet001")
    name_key = _chain(system, cs, ["Control", "ComputerName", "ComputerName"])
    system.node_set_values(name_key, [{"key": "ComputerName", "t": REG_SZ, "value": sz(POSTE["ComputerName"])}])
    tz = _chain(system, cs, ["Control", "TimeZoneInformation"])
    system.node_set_values(tz, [{"key": "TimeZoneKeyName", "t": REG_SZ, "value": sz(POSTE["TimeZoneKeyName"])}])
    inst = _chain(system, cs, ["Enum", "USBSTOR", USB["classe"], USB["serie"]])
    system.node_set_values(inst, [{"key": "FriendlyName", "t": REG_SZ, "value": sz(USB["friendly"])}])
    props = _chain(system, inst, ["Properties", USB_PROP_GUID])
    for prop, iso in (("0064", USB["premiere"]), ("0066", USB["derniere"])):
        node = _child(system, props, prop)
        system.node_set_values(node, [{"key": "", "t": REG_BINARY, "value": filetime(ns(iso))}])
    system.commit(None)

    # SAM : un compte avec V (nom) et F (dernière connexion)
    _, sam = new_hive("SAM")
    users = _chain(sam, sam.root(), ["SAM", "Domains", "Account", "Users"])
    rid = _child(sam, users, f"{COMPTE['rid']:08X}")
    sam.node_set_values(
        rid,
        [
            {"key": "V", "t": REG_BINARY, "value": _sam_v(COMPTE["nom"])},
            {"key": "F", "t": REG_BINARY, "value": _sam_f(ns(COMPTE["derniere"]))},
        ],
    )
    sam.commit(None)

    # NTUSER.DAT : UserAssist (nom codé en ROT13)
    _, ntuser = new_hive("NTUSER.DAT")
    count = _chain(ntuser, ntuser.root(), ["Software", "Microsoft", "Windows", "CurrentVersion", "Explorer", "UserAssist", USERASSIST["guid"], "Count"])
    rot13 = codecs.encode(USERASSIST["programme"], "rot_13")
    ntuser.node_set_values(count, [{"key": rot13, "t": REG_BINARY, "value": _userassist_blob()}])
    ntuser.commit(None)

    truth = {
        "systeme": SYSTEME,
        "poste": POSTE,
        "usb": {**USB, "premiere_ns": ns(USB["premiere"]), "derniere_ns": ns(USB["derniere"])},
        "userassist": {**USERASSIST, "derniere_ns": ns(USERASSIST["derniere"])},
        "compte": {**COMPTE, "derniere_ns": ns(COMPTE["derniere"])},
        "profil": PROFIL,
    }
    (out_dir / "hives.truth.json").write_text(json.dumps(truth, indent=2, ensure_ascii=False), encoding="utf-8")
    return truth


if __name__ == "__main__":
    build(Path(sys.argv[1] if len(sys.argv) > 1 else "tests/data/hives"))
    print("Hives de registre écrits.")
