"""Corpus de fichiers connus copié dans chaque système de fichiers de test.

Le corpus est synthétique (aucune donnée réelle) et déterministe à version de
Pillow égale. Le manifeste (corpus.json) décrit chaque fichier : empreinte,
type réel attendu, extension trompeuse ou non, métadonnées EXIF attendues, et
son scénario sur le disque :

- conserve  : présent sur le disque ;
- supprime  : supprimé, ses blocs restent libres et intacts ;
- realloue  : supprimé, puis ses blocs sont repris par un autre fichier ;
- ecrase    : supprimé, puis une partie de son contenu est effacée directement
              dans l'image (blocs libres mais réécrits, sans trace dans les
              métadonnées).

C'est la vérité terrain de la phase 3 (récupération).

Usage : python scripts/make_corpus.py <dossier de sortie>
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import struct
import sys
import zipfile
from pathlib import Path

from PIL import Image

MTIME = 1_796_032_800  # 2026-11-30T10:00:00Z
ATIME = 1_796_040_000  # 2026-11-30T12:00:00Z
ZIP_DATE = (2026, 11, 30, 10, 0, 0)


def prng_bytes(seed: str, size: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(f"{seed}:{counter}".encode()).digest()
        counter += 1
    return bytes(out[:size])


def jpeg_with_exif() -> bytes:
    img = Image.new("RGB", (64, 48))
    img.putdata([((x * 4) % 256, (y * 5) % 256, 128) for y in range(48) for x in range(64)])
    exif = Image.Exif()
    exif[0x010F] = "ArgusCam"  # Make
    exif[0x0110] = "Modele X-1"  # Model
    exif[0x0131] = "ARGUS corpus"  # Software
    exif[0x0132] = "2026:11:28 14:05:09"  # DateTime
    exif.get_ifd(0x8769)[0x9003] = "2026:11:28 14:05:09"  # DateTimeOriginal
    gps = exif.get_ifd(0x8825)
    gps[1] = "N"
    gps[2] = (14.0, 41.0, 30.0)  # 14°41'30" N (Dakar)
    gps[3] = "W"
    gps[4] = (17.0, 26.0, 48.0)  # 17°26'48" W
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=80, exif=exif.tobytes())
    return buf.getvalue()


def png() -> bytes:
    img = Image.new("RGB", (32, 32), (20, 120, 200))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def noise_image(seed: str, size: tuple[int, int], fmt: str, **options) -> bytes:
    """Image de bruit déterministe : peu compressible, donc plusieurs blocs sur le disque."""
    img = Image.frombytes("RGB", size, prng_bytes(seed, size[0] * size[1] * 3))
    buf = io.BytesIO()
    img.save(buf, format=fmt, **options)
    return buf.getvalue()


def pdf(text: str, pad: int = 0) -> bytes:
    body = f"BT /F1 12 Tf 50 750 Td ({text}) Tj ET".encode()
    if pad:  # commentaire PostScript : grossit le flux sans changer la page
        body += b"\n%" + prng_bytes(text, pad // 2).hex().encode()
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
        b"<< /Length %d >>\nstream\n%s\nendstream" % (len(body), body),
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, obj in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (i, obj)
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return bytes(out)


def zip_bytes(entries: dict[str, bytes], method: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as z:
        for name, data in entries.items():
            z.writestr(zipfile.ZipInfo(name, ZIP_DATE), data)
    return buf.getvalue()


def ooxml(kind: str) -> bytes:
    main = {"docx": "word/document.xml", "xlsx": "xl/workbook.xml"}[kind]
    return zip_bytes(
        {
            "[Content_Types].xml": b'<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
            main: b'<?xml version="1.0"?><document/>',
        }
    )


def ole2(seed: str, stream_sectors: int = 16) -> bytes:
    """Document Office ancien (format composé OLE2/CFB v3, secteurs de 512 octets).

    Secteur 0 : FAT ; secteur 1 : répertoire ; secteurs 2 et suivants : le flux
    « WordDocument ». Suffisant pour qu'un lecteur OLE2 l'ouvre.
    """
    free, end, fatsect, nostream = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFF
    header = bytearray(512)
    header[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<HHHHH", header, 24, 0x003E, 0x0003, 0xFFFE, 9, 6)
    struct.pack_into("<IIIIIIIII", header, 40, 0, 1, 1, 0, 0x1000, end, 0, end, 0)
    difat = [0] + [free] * 108
    struct.pack_into("<109I", header, 76, *difat)
    fat = [fatsect, end] + [3 + i for i in range(stream_sectors - 1)] + [end]
    fat += [free] * (128 - len(fat))

    def entry(name: str, kind: int, child: int, start: int, size: int) -> bytes:
        e = bytearray(128)
        raw = name.encode("utf-16-le") + b"\x00\x00" if name else b""
        e[0 : len(raw)] = raw
        struct.pack_into("<HBB", e, 64, len(raw), kind, 1)
        struct.pack_into("<III", e, 68, nostream, nostream, child)
        struct.pack_into("<IQ", e, 116, start, size)
        return bytes(e)

    directory = (
        entry("Root Entry", 5, 1, end, 0)
        + entry("WordDocument", 2, nostream, 2, stream_sectors * 512)
        + entry("", 0, nostream, 0, 0) * 2
    )
    stream = b"\xec\xa5\xc1\x00" + prng_bytes(seed, stream_sectors * 512 - 4)
    return bytes(header) + struct.pack("<128I", *fat) + directory + stream


FILETIME_EPOCH = 11_644_473_600  # secondes entre 1601-01-01 et 1970-01-01


def recycle_info(version: int, original: str, size: int, deleted_at: int) -> bytes:
    """Fichier $I de la corbeille Windows (version 1 : Vista à 8.1 ; version 2 : Windows 10 et suivants)."""
    filetime = (deleted_at + FILETIME_EPOCH) * 10_000_000
    name = original.encode("utf-16-le") + b"\x00\x00"
    head = struct.pack("<QqQ", version, size, filetime)
    if version == 1:
        return head + name.ljust(520, b"\x00")
    return head + struct.pack("<I", len(name) // 2) + name


TEXT = "Procès-verbal d'audition. Le témoin déclare : mot-clé ARGUS-CANARI-7731.\n"

def lines(prefix: str, count: int) -> bytes:
    return "".join(f"{prefix} — ligne {i:04d}.\n" for i in range(count)).encode("utf-8")


CONSERVE, SUPPRIME, REALLOUE, ECRASE = "conserve", "supprime", "realloue", "ecrase"
DELETED_AT = 1_796_113_800  # 2026-12-01T08:30:00Z
RECYCLE_DIR = "$Recycle.Bin/S-1-5-21-1004336348-1177238915-682003330-1001"
VIREMENT = pdf("Ordre de virement")
CONSIGNES = "Consignes : ne rien dire.\r\n".encode("utf-8")

# chemin -> (contenu, type réel attendu, extension cohérente, scénario)
FILES: dict[str, tuple[bytes, str, bool, str]] = {
    "rapport.txt": (("Rapport de saisie.\n" * 40).encode(), "texte", True, CONSERVE),
    "vide.txt": (b"", "vide", True, CONSERVE),
    "procès-verbal.txt": (TEXT.encode("utf-8"), "texte", True, CONSERVE),
    "photos/vacances.jpg": (jpeg_with_exif(), "jpeg", True, CONSERVE),
    "photos/capture.png": (png(), "png", True, CONSERVE),
    "photos/facture.doc": (jpeg_with_exif(), "jpeg", False, CONSERVE),
    "docs/contrat.pdf": (pdf("Contrat de bail"), "pdf", True, CONSERVE),
    "docs/notes.txt": (pdf("Notes cachees"), "pdf", False, CONSERVE),
    "docs/budget.xlsx": (ooxml("xlsx"), "xlsx", True, CONSERVE),
    "docs/lettre.docx": (ooxml("docx"), "docx", True, CONSERVE),
    "docs/archive.zip": (zip_bytes({"a.txt": b"premier", "b.txt": b"second"}), "zip", True, CONSERVE),
    "docs/profond/niveau2/niveau3/indice.txt": (b"Le code est 4471.\n", "texte", True, CONSERVE),
    "donnees/gros.bin": (prng_bytes("gros", 300_000), "inconnu", True, CONSERVE),
    # Corbeille Windows : un fichier $I (informations) et son $R (contenu), versions 2 et 1.
    f"{RECYCLE_DIR}/$IR8Q2K1.pdf": (
        recycle_info(2, "C:\\Users\\Moussa\\Documents\\virement.pdf", len(VIREMENT), DELETED_AT),
        "inconnu", True, CONSERVE,
    ),  # fmt: skip
    f"{RECYCLE_DIR}/$RR8Q2K1.pdf": (VIREMENT, "pdf", True, CONSERVE),
    f"{RECYCLE_DIR}/$I3F7A9B.txt": (
        recycle_info(1, "D:\\Partage\\consignes.txt", len(CONSIGNES), DELETED_AT + 3600),
        "inconnu", True, CONSERVE,
    ),  # fmt: skip
    f"{RECYCLE_DIR}/$R3F7A9B.txt": (CONSIGNES, "texte", True, CONSERVE),
    # Supprimés, blocs libres et intacts : à récupérer.
    "secret.docx": (ooxml("docx"), "docx", True, SUPPRIME),
    "docs/brouillon.pdf": (pdf("Brouillon detruit"), "pdf", True, SUPPRIME),
    "docs/ancien.doc": (ole2("ancien"), "ole2", True, SUPPRIME),
    "photos/plage.jpg": (noise_image("plage", (160, 120), "JPEG", quality=90), "jpeg", True, SUPPRIME),
    "photos/schema.png": (noise_image("schema", (96, 96), "PNG"), "png", True, SUPPRIME),
    "archives/ancien.zip": (
        zip_bytes({"compte.csv": prng_bytes("compte", 12_000), "liste.csv": prng_bytes("liste", 12_000)}, zipfile.ZIP_STORED),
        "zip", True, SUPPRIME,
    ),  # fmt: skip
    "notes/memo.txt": (lines("Mémo de réunion", 120), "texte", True, SUPPRIME),
    # Supprimés puis blocs repris par un autre fichier : jamais « intacts ».
    "archives/rapport-2025.pdf": (pdf("Rapport annuel 2025", pad=20_000), "pdf", True, REALLOUE),
    "photos/identite.jpg": (noise_image("identite", (128, 128), "JPEG", quality=90), "jpeg", True, REALLOUE),
    "notes/journal.txt": (lines("Journal de bord", 150), "texte", True, REALLOUE),
    # Supprimés puis 4 Kio effacés au milieu du contenu, dans l'image : jamais « intacts ».
    "archives/sauvegarde.zip": (
        zip_bytes({f"part{i}.bin": prng_bytes(f"sauvegarde{i}", 16_000) for i in range(3)}, zipfile.ZIP_STORED),
        "zip", True, ECRASE,
    ),  # fmt: skip
    "photos/carte.png": (noise_image("carte", (128, 128), "PNG"), "png", True, ECRASE),
}

# Zone effacée dans le contenu des fichiers « ecrase » (octets, relatifs au début du fichier).
WIPE_OFFSET, WIPE_SIZE = 16_384, 4_096

# Corbeille : fichier $I -> ce qu'ARGUS doit en lire.
RECYCLE = {
    f"{RECYCLE_DIR}/$IR8Q2K1.pdf": {
        "version": 2, "chemin_origine": "C:\\Users\\Moussa\\Documents\\virement.pdf",
        "taille": len(VIREMENT), "supprime_le": DELETED_AT, "contenu": f"{RECYCLE_DIR}/$RR8Q2K1.pdf",
    },
    f"{RECYCLE_DIR}/$I3F7A9B.txt": {
        "version": 1, "chemin_origine": "D:\\Partage\\consignes.txt",
        "taille": len(CONSIGNES), "supprime_le": DELETED_AT + 3600, "contenu": f"{RECYCLE_DIR}/$R3F7A9B.txt",
    },
}  # fmt: skip

# Flux de données alternatif ajouté sur NTFS uniquement.
ADS = {"docs/contrat.pdf": ("Zone.Identifier", b"[ZoneTransfer]\r\nZoneId=3\r\n")}

EXIF_EXPECTED = {
    "make": "ArgusCam",
    "model": "Modele X-1",
    "software": "ARGUS corpus",
    "datetime_original": "2026:11:28 14:05:09",
    "gps_latitude": 14.691667,
    "gps_longitude": -17.446667,
}


def main(out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "mtime": MTIME, "atime": ATIME, "files": {}, "ads": {}, "exif": EXIF_EXPECTED,
        "effacement": {"offset": WIPE_OFFSET, "taille": WIPE_SIZE}, "corbeille": RECYCLE,
    }  # fmt: skip
    for rel, (data, kind, coherent, scenario) in FILES.items():
        path = out_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        os.utime(path, (ATIME, MTIME))
        manifest["files"][rel] = {
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "type": kind,
            "extension_coherente": coherent,
            "scenario": scenario,
            "supprime": scenario != CONSERVE,
        }
    for rel, (stream, data) in ADS.items():
        manifest["ads"][rel] = {
            "stream": stream,
            "content": data.decode("ascii"),
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
    (out_dir.parent / "corpus.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    return manifest


if __name__ == "__main__":
    main(Path(sys.argv[1]))
