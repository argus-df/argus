"""Structure des formats récupérables : où un fichier finit, et s'il est intact.

Chaque contrôle part du premier octet d'un contenu (fichier supprimé relu, ou
candidat trouvé par carving) et rend :

- la longueur de l'objet complet, quand sa fin est trouvée ;
- un statut :
    verifie        les sommes de contrôle internes du format concordent
                   (PNG : CRC de chaque bloc ; ZIP et Office récent : CRC-32 de
                   chaque entrée) ;
    coherent       la structure est complète et cohérente, mais le format n'a
                   pas de somme de contrôle (JPEG, PDF, OLE2) : une altération
                   à l'intérieur des données n'est pas détectable ;
    invalide       la structure est complète mais fausse : contenu altéré, ou
                   assemblé à partir de blocs qui n'étaient pas les siens ;
    tronque        la fin de l'objet n'est pas dans les données disponibles ;
    non_verifiable le format n'a pas de structure contrôlable (texte, inconnu).
"""

from __future__ import annotations

import io
import re
import struct
import warnings
import zipfile
import zlib
from dataclasses import dataclass

VERIFIE, COHERENT, INVALIDE, TRONQUE, NON_VERIFIABLE = "verifie", "coherent", "invalide", "tronque", "non_verifiable"
COMPLETE = (VERIFIE, COHERENT)


@dataclass(frozen=True)
class Check:
    status: str
    detail: str
    kind: str  # type affiné (docx, xlsx...) ou type d'origine
    length: int | None = None  # longueur de l'objet complet à partir de l'octet 0

    @property
    def complete(self) -> bool:
        return self.status in COMPLETE


# --- JPEG ----------------------------------------------------------------------------


def _jpeg(data: bytes) -> Check:
    if not data.startswith(b"\xff\xd8\xff"):
        return Check(INVALIDE, "Signature JPEG absente.", "jpeg")
    pos, n, scans = 2, len(data), 0
    while True:
        if pos >= n:
            return Check(TRONQUE, "Fin d'image (FFD9) absente des données disponibles.", "jpeg")
        if data[pos] != 0xFF:
            return Check(INVALIDE, f"Marqueur attendu à l'octet {pos}.", "jpeg")
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            return Check(TRONQUE, "Données interrompues dans un marqueur.", "jpeg")
        marker = data[pos]
        pos += 1
        if marker == 0xD9:
            end = pos
            break
        if 0xD0 <= marker <= 0xD7 or marker == 0x01:
            continue
        if pos + 2 > n:
            return Check(TRONQUE, "Segment JPEG interrompu.", "jpeg")
        seglen = struct.unpack_from(">H", data, pos)[0]
        if seglen < 2:
            return Check(INVALIDE, f"Longueur de segment invalide à l'octet {pos}.", "jpeg")
        pos += seglen
        if marker == 0xDA:  # données compressées jusqu'au prochain marqueur (hors RSTn et FF00)
            scans += 1
            while True:
                i = data.find(b"\xff", pos)
                if i < 0 or i + 1 >= n:
                    return Check(TRONQUE, "Données d'image interrompues avant la fin (FFD9).", "jpeg")
                nxt = data[i + 1]
                if nxt == 0x00 or 0xD0 <= nxt <= 0xD7 or nxt == 0xFF:
                    pos = i + 1
                    continue
                pos = i
                break
    if not scans:
        return Check(INVALIDE, "Aucune donnée d'image (SOS) avant la fin.", "jpeg", end)
    try:
        from PIL import Image

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Image.open(io.BytesIO(data[:end])) as img:
                img.load()
    except Exception as exc:  # noqa: BLE001 - toute erreur de décodage invalide l'image
        return Check(INVALIDE, f"Image non décodable : {exc}", "jpeg", end)
    return Check(COHERENT, "Structure JPEG complète et image décodable (le format n'a pas de somme de contrôle).", "jpeg", end)


# --- PNG -----------------------------------------------------------------------------


def _png(data: bytes) -> Check:
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return Check(INVALIDE, "Signature PNG absente.", "png")
    pos, n, chunks, bad = 8, len(data), 0, []
    while True:
        if pos + 12 > n:
            return Check(TRONQUE, "Bloc PNG IEND absent des données disponibles.", "png")
        length = struct.unpack_from(">I", data, pos)[0]
        ctype = data[pos + 4 : pos + 8]
        if length > 0x7FFFFFFF or not ctype.isalpha():
            return Check(INVALIDE, f"En-tête de bloc PNG invalide à l'octet {pos}.", "png")
        end = pos + 12 + length
        if end > n:
            return Check(TRONQUE, "Bloc PNG interrompu.", "png")
        chunks += 1
        if zlib.crc32(data[pos + 4 : end - 4]) != struct.unpack_from(">I", data, end - 4)[0]:
            bad.append(f"{ctype.decode('ascii')} n° {chunks}")
        pos = end
        if ctype == b"IEND":
            break
    if bad:
        return Check(INVALIDE, f"CRC faux pour {len(bad)} bloc(s) sur {chunks} ({', '.join(bad[:3])}) : contenu altéré.", "png", pos)
    return Check(VERIFIE, f"{chunks} blocs PNG, CRC tous concordants.", "png", pos)


# --- PDF -----------------------------------------------------------------------------

STARTXREF = re.compile(rb"startxref\s+(\d+)\s*%%EOF")
XREF_SECTION = re.compile(rb"xref\s+(\d+)\s+(\d+)\s+")
OBJ_AT = re.compile(rb"(\d+)\s+(\d+)\s+obj")
NEXT_REVISION = re.compile(rb"\s*(\d+\s+\d+\s+obj|xref)")


def _pdf_end_candidates(data: bytes) -> list[int]:
    limit = data.find(b"%PDF-", 5)  # un autre document commence : on ne le dépasse pas
    limit = len(data) if limit < 0 else limit
    ends, pos = [], 0
    while True:
        i = data.find(b"%%EOF", pos, limit)
        if i < 0:
            return ends
        end = i + 5
        if data[end : end + 2] == b"\r\n":
            end += 2
        elif data[end : end + 1] in (b"\n", b"\r"):
            end += 1
        ends.append(end)
        pos = i + 5


def _pdf_check_xref(doc: bytes) -> str | None:
    """Vérifie la table de références croisée désignée par le dernier startxref. Renvoie l'erreur."""
    matches = list(STARTXREF.finditer(doc))
    if not matches:
        return "startxref absent avant %%EOF."
    off = int(matches[-1].group(1))
    if off >= len(doc):
        return f"startxref ({off}) hors du document."
    if OBJ_AT.match(doc, off):
        return None  # flux de références (PDF 1.5+) : seule la cible est contrôlée
    m = XREF_SECTION.match(doc, off)
    if not m:
        return f"startxref ({off}) ne désigne ni « xref » ni un objet."
    pos = m.start()
    pos = doc.find(b"xref", pos) + 4
    while True:
        sec = re.compile(rb"\s*(\d+)\s+(\d+)\s*\r?\n").match(doc, pos)
        if not sec:
            return None
        first, count = int(sec.group(1)), int(sec.group(2))
        pos = sec.end()
        for k in range(count):
            line = doc[pos : pos + 20]
            entry = re.match(rb"(\d{10}) (\d{5}) ([nf])", line)
            if not entry:
                return f"Entrée de références croisées illisible (objet {first + k})."
            if entry.group(3) == b"n":
                target = int(entry.group(1))
                obj = OBJ_AT.match(doc, target)
                if not obj or int(obj.group(1)) != first + k:
                    return f"L'objet {first + k} n'est pas à l'octet {target} annoncé : contenu altéré ou déplacé."
            pos += 20


def _pdf(data: bytes) -> Check:
    if not data.startswith(b"%PDF-"):
        return Check(INVALIDE, "Signature PDF absente.", "pdf")
    ends = _pdf_end_candidates(data)
    if not ends:
        return Check(TRONQUE, "Marqueur de fin %%EOF absent des données disponibles.", "pdf")
    # Mises à jour incrémentales : on prolonge tant qu'une révision suit immédiatement.
    chosen = ends[0]
    for end in ends:
        chosen = end
        if not NEXT_REVISION.match(data[end : end + 64]):
            break
    error = _pdf_check_xref(data[:chosen])
    if error:
        return Check(INVALIDE, error, "pdf", chosen)
    return Check(COHERENT, "Structure PDF complète, références croisées cohérentes (pas de somme de contrôle).", "pdf", chosen)


# --- ZIP et Office récent (OOXML, OpenDocument) ----------------------------------------


def _zip_kind(names: list[str]) -> str:
    if any(n.startswith("word/") for n in names):
        return "docx"
    if any(n.startswith("xl/") for n in names):
        return "xlsx"
    if any(n.startswith("ppt/") for n in names):
        return "pptx"
    if names and names[0] == "mimetype":
        return "odf"
    return "zip"


def _zip(data: bytes) -> Check:
    if not data.startswith(b"PK\x03\x04"):
        return Check(INVALIDE, "Signature ZIP absente.", "zip")
    pos = 0
    while True:
        e = data.find(b"PK\x05\x06", pos)
        if e < 0 or e + 22 > len(data):
            return Check(TRONQUE, "Fin de répertoire central ZIP absente des données disponibles.", "zip")
        cd_size, cd_off, comment = struct.unpack_from("<IIH", data, e + 12)
        if cd_off + cd_size == e:
            end = e + 22 + comment
            break
        pos = e + 4
    if end > len(data):
        return Check(TRONQUE, "Commentaire ZIP interrompu.", "zip")
    try:
        with zipfile.ZipFile(io.BytesIO(data[:end])) as zf:
            names = zf.namelist()
            kind = _zip_kind(names)
            bad = zf.testzip()
    except Exception as exc:  # noqa: BLE001 - archive illisible = invalide
        return Check(INVALIDE, f"Archive illisible : {exc}", "zip", end)
    if bad is not None:
        return Check(INVALIDE, f"CRC-32 faux pour l'entrée « {bad} » : contenu altéré.", kind, end)
    return Check(VERIFIE, f"{len(names)} entrée(s), CRC-32 tous concordants.", kind, end)


# --- OLE2 (Office ancien : .doc, .xls, .ppt, .msg) ---------------------------------------

FREESECT, ENDOFCHAIN = 0xFFFFFFFF, 0xFFFFFFFE
OLE_KINDS = {"WordDocument": "document Word", "Workbook": "classeur Excel", "Book": "classeur Excel",
             "PowerPoint Document": "présentation PowerPoint", "__substg1.0_0037001F": "message Outlook"}  # fmt: skip


def _chain(fat: list[int], start: int, limit: int) -> list[int] | None:
    out, seen, s = [], set(), start
    while s != ENDOFCHAIN:
        if s >= len(fat) or s in seen or len(out) > limit:
            return None
        seen.add(s)
        out.append(s)
        s = fat[s]
    return out


def _ole2(data: bytes) -> Check:
    if not data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") or len(data) < 512:
        return Check(INVALIDE if len(data) >= 512 else TRONQUE, "En-tête OLE2 absent ou incomplet.", "ole2")
    ss = 1 << struct.unpack_from("<H", data, 30)[0]
    if ss not in (512, 4096):
        return Check(INVALIDE, f"Taille de secteur OLE2 invalide ({ss}).", "ole2")
    num_fat, first_dir = struct.unpack_from("<II", data, 44)
    cutoff = struct.unpack_from("<I", data, 56)[0]
    first_difat, num_difat = struct.unpack_from("<II", data, 68)

    def sector(sid: int) -> bytes | None:
        off = ss + sid * ss
        return data[off : off + ss] if off + ss <= len(data) else None

    fat_sids = [s for s in struct.unpack_from("<109I", data, 76) if s != FREESECT][:num_fat]
    d = first_difat
    for _ in range(num_difat):
        block = sector(d)
        if block is None:
            return Check(TRONQUE, "Secteur DIFAT hors des données disponibles.", "ole2")
        entries = struct.unpack(f"<{ss // 4}I", block)
        fat_sids += [s for s in entries[:-1] if s != FREESECT]
        d = entries[-1]
    fat_sids = fat_sids[:num_fat]
    if len(fat_sids) != num_fat:
        return Check(INVALIDE, "Table FAT OLE2 incomplète.", "ole2")
    fat: list[int] = []
    for sid in fat_sids:
        block = sector(sid)
        if block is None:
            return Check(TRONQUE, "Secteur de FAT OLE2 hors des données disponibles.", "ole2")
        fat.extend(struct.unpack(f"<{ss // 4}I", block))
    used = [i for i, v in enumerate(fat) if v != FREESECT]
    if not used:
        return Check(INVALIDE, "FAT OLE2 vide.", "ole2")
    end = ss + (used[-1] + 1) * ss
    if end > len(data):
        return Check(TRONQUE, "Le document OLE2 dépasse les données disponibles.", "ole2")
    limit = used[-1] + 1
    dir_chain = _chain(fat, first_dir, limit)
    if not dir_chain:
        return Check(INVALIDE, "Chaîne du répertoire OLE2 invalide.", "ole2", end)
    directory = b"".join(sector(s) for s in dir_chain)
    label, streams = None, 0
    for pos in range(0, len(directory), 128):
        e = directory[pos : pos + 128]
        name_len, etype = struct.unpack_from("<HB", e, 64)
        if etype == 0:
            continue
        name = e[: max(0, name_len - 2)].decode("utf-16-le", errors="replace")
        start, size = struct.unpack_from("<IQ", e, 116)
        if ss == 512:
            size &= 0xFFFFFFFF
        if pos == 0 and etype != 5:
            return Check(INVALIDE, "Première entrée du répertoire OLE2 différente de la racine.", "ole2", end)
        if etype == 2:
            streams += 1
            label = label or OLE_KINDS.get(name)
            if size >= cutoff:
                chain = _chain(fat, start, limit)
                if chain is None or len(chain) != (size + ss - 1) // ss:
                    return Check(INVALIDE, f"Flux « {name} » : chaîne de secteurs incohérente avec sa taille.", "ole2", end)
    desc = f"{label}, " if label else ""
    return Check(COHERENT, f"Structure OLE2 complète ({desc}{streams} flux), sans somme de contrôle.", "ole2", end)


# --- Point d'entrée ------------------------------------------------------------------

CHECKERS = {"jpeg": _jpeg, "png": _png, "pdf": _pdf, "zip": _zip, "docx": _zip, "xlsx": _zip, "pptx": _zip,
            "odf": _zip, "ole2": _ole2}  # fmt: skip


def check(kind: str, data: bytes) -> Check:
    """Contrôle de structure d'un contenu dont le type réel (signature) est `kind`."""
    checker = CHECKERS.get(kind)
    if checker is None:
        return Check(NON_VERIFIABLE, "Format sans structure contrôlable : seule l'allocation des blocs renseigne.", kind)
    return checker(data)
