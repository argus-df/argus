"""Corpus de fichiers connus copié dans chaque système de fichiers de test.

Le corpus est synthétique (aucune donnée réelle) et déterministe à version de
Pillow égale. Le manifeste (corpus.json) décrit chaque fichier : empreinte,
type réel attendu, extension trompeuse ou non, métadonnées EXIF attendues, et
s'il est supprimé après copie.

Usage : python scripts/make_corpus.py <dossier de sortie>
"""

from __future__ import annotations

import hashlib
import io
import json
import os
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


def pdf(text: str) -> bytes:
    body = f"BT /F1 12 Tf 50 750 Td ({text}) Tj ET".encode()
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


def zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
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


TEXT = "Procès-verbal d'audition. Le témoin déclare : mot-clé ARGUS-CANARI-7731.\n"

# chemin -> (contenu, type réel attendu, extension cohérente, supprimé après copie)
FILES: dict[str, tuple[bytes, str, bool, bool]] = {
    "rapport.txt": (("Rapport de saisie.\n" * 40).encode(), "texte", True, False),
    "vide.txt": (b"", "vide", True, False),
    "procès-verbal.txt": (TEXT.encode("utf-8"), "texte", True, False),
    "photos/vacances.jpg": (jpeg_with_exif(), "jpeg", True, False),
    "photos/capture.png": (png(), "png", True, False),
    "photos/facture.doc": (jpeg_with_exif(), "jpeg", False, False),
    "docs/contrat.pdf": (pdf("Contrat de bail"), "pdf", True, False),
    "docs/notes.txt": (pdf("Notes cachees"), "pdf", False, False),
    "docs/budget.xlsx": (ooxml("xlsx"), "xlsx", True, False),
    "docs/lettre.docx": (ooxml("docx"), "docx", True, False),
    "docs/archive.zip": (zip_bytes({"a.txt": b"premier", "b.txt": b"second"}), "zip", True, False),
    "docs/profond/niveau2/niveau3/indice.txt": (b"Le code est 4471.\n", "texte", True, False),
    "donnees/gros.bin": (prng_bytes("gros", 300_000), "inconnu", True, False),
    "secret.docx": (ooxml("docx"), "docx", True, True),
    "docs/brouillon.pdf": (pdf("Brouillon detruit"), "pdf", True, True),
}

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
    manifest = {"mtime": MTIME, "atime": ATIME, "files": {}, "ads": {}, "exif": EXIF_EXPECTED}
    for rel, (data, kind, coherent, deleted) in FILES.items():
        path = out_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        os.utime(path, (ATIME, MTIME))
        manifest["files"][rel] = {
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "type": kind,
            "extension_coherente": coherent,
            "supprime": deleted,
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
