"""Phase 6 : analyse d'octets du registre, testée sans hive (vérité terrain directe).

Ces fonctions pures portent la logique la plus délicate (FILETIME, UserAssist,
structures SAM « V » et « F », ROT13). Les hives réels sont éprouvés à part, sur
le corpus produit en CI (voir test_phase6_hives, ignoré faute de hivex sous
Windows). Ici, chaque octet est connu, donc la vérité terrain est indépendante.
"""

from __future__ import annotations

import codecs
import struct

from argus.forensics import horodatage as ho
from argus.forensics import registre as r

UNIX = 1_780_315_200  # 2026-06-01T12:00:00Z
NS = UNIX * 1_000_000_000
FILETIME = (UNIX + ho.FILETIME_EPOCH) * 10_000_000  # unités de 100 ns depuis 1601


def test_filetime_to_ns():
    assert ho.filetime_to_ns(FILETIME) == NS
    assert ho.filetime_to_ns(0) is None
    assert ho.filetime_to_ns(None) is None


def test_webkit_to_ns():
    assert ho.webkit_to_ns((UNIX + ho.FILETIME_EPOCH) * 1_000_000) == NS
    assert ho.webkit_to_ns(0) is None


def test_unix_micros_to_ns():
    assert ho.unix_micros_to_ns(UNIX * 1_000_000) == NS
    assert ho.unix_micros_to_ns(0) is None


def test_parse_filetime_binary():
    assert r.parse_filetime_binary(struct.pack("<Q", FILETIME)) == NS
    assert r.parse_filetime_binary(b"\x00" * 8) is None  # 0 = jamais
    assert r.parse_filetime_binary(b"court") is None  # moins de 8 octets
    assert r.parse_filetime_binary("pas des octets") is None


def test_parse_userassist():
    raw = bytearray(72)
    struct.pack_into("<I", raw, 4, 7)  # 7 exécutions
    struct.pack_into("<Q", raw, 60, FILETIME)
    assert r.parse_userassist(bytes(raw)) == (7, NS)
    # jamais exécuté : FILETIME nul -> pas d'horodatage, mais le compte reste lisible
    raw0 = bytearray(72)
    struct.pack_into("<I", raw0, 4, 0)
    assert r.parse_userassist(bytes(raw0)) == (0, None)
    assert r.parse_userassist(b"court") == (None, None)


def test_decode_userassist_name():
    chemin = r"{CEB24713-18A6-4859-97EA-23A6EA7F4C8D}\Microsoft.Windows.Explorer"
    encode = codecs.encode(chemin, "rot_13")
    assert r.decode_userassist_name(encode) == chemin


def test_parse_sam_v():
    nom = "Paul Martin".encode("utf-16-le")
    blob = bytearray(0xCC + len(nom))
    struct.pack_into("<I", blob, 0x0C, 0)  # décalage relatif à 0xCC
    struct.pack_into("<I", blob, 0x10, len(nom))
    blob[0xCC : 0xCC + len(nom)] = nom
    assert r.parse_sam_v(bytes(blob)) == "Paul Martin"
    assert r.parse_sam_v(b"trop court") is None


def test_parse_sam_f():
    f = bytearray(0x50)
    struct.pack_into("<Q", f, 8, FILETIME)
    assert r.parse_sam_f(bytes(f)) == NS
    assert r.parse_sam_f(bytes(0x50)) is None  # dernier logon 0 = jamais connecté
    assert r.parse_sam_f(b"court") is None
