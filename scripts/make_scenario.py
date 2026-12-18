"""Construit l'image disque d'un scénario de formation et sa vérité terrain.

    # 1. contenus (sans droits particuliers ; Pillow pour les JPEG avec EXIF)
    uv run --with pillow --no-project python scripts/make_scenario.py contenus formation/scenarios/<id> <sortie>
    # 2. image et vérité terrain (Linux, root : partitions, montages en boucle ; outils TSK)
    sudo TSK_PREFIX=/opt/tsk python3 scripts/make_scenario.py image formation/scenarios/<id> <sortie>
    # 3. paquet d'exercice remis au candidat, et clé de correction gardée par le formateur (EF-70)
    uv run python scripts/make_scenario.py paquet formation/scenarios/<id> <sortie>

Sujet d'examen (EF-72, EF-73) : une variante par candidat, tirée d'un secret du formateur.

    uv run python scripts/make_scenario.py secret <fichier du secret>          # une fois par session
    uv run python scripts/make_scenario.py variante formation/scenarios/<id> <sortie>/sujet \
        --secret <fichier du secret> --candidat C-2026-001
    # puis contenus, image et paquet sur <sortie>/sujet, comme pour un scénario :
    uv run python scripts/make_scenario.py paquet <sortie>/sujet <sortie> --examen C-2026-001 --duree-min 480

Le scénario (scenario.json) décrit le disque, les fichiers, leur date de modification et leur
sort : « conserve », « supprime » (blocs laissés libres et intacts) ou « ecrase » (supprimé,
puis 4 Kio de son contenu mis à zéro directement dans la partition). Comme
scripts/make_disk_images.sh, l'image est faite avec les outils du système (mkfs, ntfs-3g,
montages en boucle) : ce sont de vrais systèmes de fichiers, pas des imitations.

La vérité terrain vient de l'intention du scénario (contenus, empreintes, dates), confrontée
à The Sleuth Kit en ligne de commande : chaque fichier supprimé est relu par icat, et son
état (intact, partiel, métadonnées seules) doit concorder avec ce que le scénario a fait. Une
discordance arrête la génération : le scénario serait faux, pas le candidat.

Sortie :
    <sortie>/contenus/...          fichiers du scénario, tels qu'écrits sur le disque
    <sortie>/contenus.json         empreintes et tailles
    <sortie>/remise/<id>.raw|.E01  ce que reçoit le candidat
    <sortie>/<id>.raw              l'image brute
    <sortie>/verite-terrain.json   réponses attendues ; à ne jamais remettre au candidat
    <sortie>/tsk/                  sorties de mmls, fsstat, fls, icat
    <sortie>/paquet/               paquet d'exercice : énoncé, image, vérité terrain chiffrée
    <sortie>/cle-de-correction.txt clé du paquet ; à garder par le formateur, hors du paquet
    <sortie>/sujet/                scénario et énoncé d'une variante (étape « variante ») ; la
                                   variante est un scénario : elle trahit les réponses
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

SECTOR = 512
EFFACEMENT = (4096, 4096)  # « ecrase » : décalage et taille de la zone mise à zéro dans le contenu
FILETIME_EPOCH = 11_644_473_600


# --- contenus ------------------------------------------------------------------------------------


def prng(seed: str, size: int) -> bytes:
    out, counter = bytearray(), 0
    while len(out) < size:
        out += hashlib.sha256(f"{seed}:{counter}".encode()).digest()
        counter += 1
    return bytes(out[:size])


NOMS = ["Diop", "Ndiaye", "Fall", "Sow", "Ba", "Faye", "Gueye", "Sarr", "Cissé", "Diallo", "Mbaye", "Kane",
        "Thiam", "Seck", "Niang", "Camara", "Touré", "Sy", "Ndour", "Badji"]  # fmt: skip
PRENOMS = ["Awa", "Moussa", "Fatou", "Ibrahima", "Aminata", "Cheikh", "Mariama", "Ousmane", "Khady", "Mamadou",
           "Ndèye", "Abdoulaye", "Coumba", "Lamine", "Rokhaya", "Babacar"]  # fmt: skip
VILLES = ["Dakar", "Thiès", "Saint-Louis", "Ziguinchor", "Kaolack", "Touba", "Mbour", "Rufisque", "Louga", "Kolda"]


def csv_clients(seed: str, lignes: int) -> bytes:
    """Clients fictifs : noms tirés de listes, numéros au format sénégalais sans réalité."""
    rnd = random.Random(seed)
    rows = ["id;nom;prenom;telephone;ville;encours_fcfa"]
    for i in range(1, lignes + 1):
        tel = f"7{rnd.choice('05678')} {rnd.randrange(1000):03d} {rnd.randrange(100):02d} {rnd.randrange(100):02d}"
        rows.append(f"{i};{rnd.choice(NOMS)};{rnd.choice(PRENOMS)};{tel};{rnd.choice(VILLES)};"
                    f"{rnd.randrange(5, 5000) * 1000}")  # fmt: skip
    return ("\n".join(rows) + "\n").encode("utf-8")


def _pdf_text(s: str) -> bytes:
    raw = s.encode("cp1252", errors="replace")
    return b"(" + raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)") + b")"


def pdf(seed: str, titre: str, lignes: list[str], remplissage: int) -> bytes:
    """PDF valide (table xref exacte) ; un flux d'octets pseudo-aléatoires tient lieu d'image
    numérisée et rend le contenu unique sur le disque."""
    ops = [b"BT /F1 16 Tf 50 780 Td " + _pdf_text(titre) + b" Tj ET"]
    for i, ligne in enumerate(lignes):
        ops.append(b"BT /F1 11 Tf 50 %d Td " % (740 - 18 * i) + _pdf_text(ligne) + b" Tj ET")
    content = b"\n".join(ops)
    blob = prng(seed + ":pdf", remplissage)
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        b"<< /Length %d >>\nstream\n" % len(blob) + blob + b"\nendstream",
    ]
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for n, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % n + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for off in offsets:
        out += b"%010d 00000 n \n" % off
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return bytes(out)


def png(seed: str, largeur: int, hauteur: int) -> bytes:
    """PNG en couleurs vraies, pixels pseudo-aléatoires (incompressibles) : chaque bloc du
    fichier est unique, et la somme de contrôle de chaque segment détecte une altération."""
    rows = b"".join(b"\x00" + prng(f"{seed}:png:{y}", largeur * 3) for y in range(hauteur))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    ihdr = struct.pack(">IIBBBBB", largeur, hauteur, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b"")


def jpeg(seed: str, largeur: int, hauteur: int, exif: dict) -> bytes:
    from PIL import Image  # seulement pour l'étape « contenus »

    noise = prng(seed + ":jpeg", largeur * hauteur)
    img = Image.new("RGB", (largeur, hauteur))
    img.putdata([((x * 3 + noise[y * largeur + x] // 8) % 256, (y * 2) % 256, 90 + noise[y * largeur + x] // 4)
                 for y in range(hauteur) for x in range(largeur)])  # fmt: skip
    ex = Image.Exif()
    for tag, key in ((0x010F, "make"), (0x0110, "model"), (0x0132, "datetime")):
        if key in exif:
            ex[tag] = exif[key]
    if "datetime_original" in exif:
        ex.get_ifd(0x8769)[0x9003] = exif["datetime_original"]
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=90, exif=ex.tobytes())
    return buf.getvalue()


ZIP_DATE = (2026, 1, 1, 0, 0, 0)


def zip_bytes(seed: str, fichiers: dict, date=ZIP_DATE) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, spec in fichiers.items():
            info = zipfile.ZipInfo(name, date_time=date)
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, generer(f"{seed}/{name}", spec))
    return buf.getvalue()


def docx(seed: str, paragraphes: list[str], remplissage: int) -> bytes:
    """Document Word minimal ; une image incompressible (word/media) lui donne sa taille."""
    from xml.sax.saxutils import escape

    body = "".join(f"<w:p><w:r><w:t>{escape(p)}</w:t></w:r></w:p>" for p in paragraphes)
    files = {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
        "_rels/.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
        'officeDocument" Target="word/document.xml"/></Relationships>',
        "word/document.xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{body}</w:body></w:document>",
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in files.items():
            info = zipfile.ZipInfo(name, date_time=ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, text.encode("utf-8"))
        side = max(8, int((remplissage / 3) ** 0.5))
        info = zipfile.ZipInfo("word/media/image1.png", date_time=ZIP_DATE)
        z.writestr(info, png(seed + ":docx", side, side))  # stocké : déjà compressé
    return buf.getvalue()


def journal_apache(seed: str, spec: dict) -> bytes:
    """Trafic ordinaire (adresses du bloc documentaire 198.51.100.0/24) et lignes d'attaque,
    intercalées à leur date."""
    rnd = random.Random(seed)
    t = datetime.fromisoformat(spec["debut"].replace("Z", "+00:00"))
    pages = ["/", "/contact.php", "/adherents/", "/actualites/", "/static/style.css", "/static/logo.svg"]
    lines = []
    for _ in range(spec["lignes_normales"]):
        t += timedelta(seconds=rnd.randrange(60, 900))
        ip = f"198.51.100.{rnd.randrange(2, 250)}"
        lines.append((t, f'{ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {rnd.choice(pages)} HTTP/1.1" '
                         f'200 {rnd.randrange(300, 9000)} "-" "Mozilla/5.0"'))  # fmt: skip
    for line in spec["attaque"]:
        stamp = re.search(r"\[([^\]]+)\]", line).group(1)
        lines.append((datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S %z"), line))
    lines.sort(key=lambda x: x[0])
    return ("\n".join(line for _, line in lines) + "\n").encode("utf-8")


def generer(seed: str, spec: dict) -> bytes:
    kind = spec["type"]
    if kind == "texte":
        return spec["texte"].encode("utf-8")
    if kind == "csv_clients":
        return csv_clients(seed, spec["lignes"])
    if kind == "pdf":
        return pdf(seed, spec["titre"], spec.get("lignes", []), spec.get("remplissage", 4000))
    if kind == "docx":
        return docx(seed, spec["paragraphes"], spec.get("remplissage", 4000))
    if kind == "zip":
        return zip_bytes(seed, spec["fichiers"])
    if kind == "png":
        return png(seed, spec["largeur"], spec["hauteur"])
    if kind == "jpeg":
        return jpeg(seed, spec["largeur"], spec["hauteur"], spec.get("exif", {}))
    if kind == "journal_apache":
        return journal_apache(seed, spec)
    raise ValueError(f"type de contenu inconnu : {kind}")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def graine_contenus(scenario: dict) -> str:
    """Graine des octets générés : l'identifiant du scénario, ou celle de la variante."""
    return scenario.get("graine_contenus", scenario["id"])


def etape_contenus(scenario: dict, out: Path) -> None:
    base = out / "contenus"
    if base.exists():
        shutil.rmtree(base)
    manifest = {"fichiers": {}, "corbeille": []}
    for f in scenario["fichiers"]:
        data = generer(f"{graine_contenus(scenario)}/{f['chemin']}", f["contenu"])
        if f["sort"] == "ecrase":
            off, size = EFFACEMENT
            assert len(data) >= off + size + 512, f"{f['chemin']} : trop petit pour être écrasé"
        dest = base / "fs" / f["chemin"]
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        entry = {"sha256": sha256(data), "taille": len(data), "sort": f["sort"]}
        if f["contenu"]["type"] == "zip":
            entry["zip_noms"] = sorted(f["contenu"]["fichiers"])
        manifest["fichiers"][f["chemin"]] = entry
    for i, c in enumerate(scenario.get("corbeille", [])):
        data = generer(f"{graine_contenus(scenario)}/corbeille/{i}", c["contenu"])
        (base / "corbeille").mkdir(parents=True, exist_ok=True)
        (base / "corbeille" / f"{i}.bin").write_bytes(data)
        manifest["corbeille"].append({"sha256": sha256(data), "taille": len(data)})
    (out / "contenus.json").write_text(json.dumps(manifest, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"{len(manifest['fichiers'])} fichiers et {len(manifest['corbeille'])} élément(s) de corbeille générés")


# --- image ---------------------------------------------------------------------------------------


def run(*cmd: str, **kw) -> str:
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw).stdout


def epoch_ns(iso: str) -> int:
    return int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()) * 1_000_000_000


def info_recyclebin(chemin_origine: str, taille: int, supprime_le: str) -> bytes:
    """Fichier $I de la corbeille, version 2 (Windows 10 et suivants)."""
    ft = (epoch_ns(supprime_le) // 100) + FILETIME_EPOCH * 10_000_000
    path = (chemin_origine + "\0").encode("utf-16-le")
    return struct.pack("<qqqI", 2, taille, ft, len(chemin_origine) + 1) + path


def partition_loop(img: Path, debut: int, secteurs: int) -> str:
    return run("losetup", "--show", "-f", "-o", str(debut * SECTOR), "--sizelimit", str(secteurs * SECTOR),
               str(img)).strip()  # fmt: skip


def creer_table(img: Path, disque: dict) -> None:
    lines = []
    for p in disque["partitions"]:
        if disque["table"] == "mbr":
            kind = {"fat32": "c", "ntfs": "7", "ext4": "83"}[p["systeme"]]
        else:
            kind = {"ntfs": "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", "fat32": "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
                    "ext4": "0FC63DAF-8483-4772-8E79-3D69D8477DE4"}[p["systeme"]]  # fmt: skip
        lines.append(f"start={p['debut']}, size={p['secteurs']}, type={kind}")
    label = "dos" if disque["table"] == "mbr" else "gpt"
    subprocess.run(["sfdisk", "-q", str(img)], input=f"label: {label}\n" + "\n".join(lines) + "\n",
                   text=True, check=True)  # fmt: skip


def formater_et_monter(dev: str, p: dict, mnt: Path) -> None:
    fs = p["systeme"]
    if fs == "fat32":
        run("mkfs.vfat", "-F", "32", "-n", p["etiquette"][:11].upper(), dev)
        # tz=UTC : l'heure locale écrite sur le support est l'heure UTC demandée par le scénario.
        run("mount", "-t", "vfat", "-o", "utf8,tz=UTC", dev, str(mnt))
    elif fs == "ntfs":
        run("mkntfs", "-Q", "-q", "-L", p["etiquette"], "-p", str(p["debut"]), "-H", "255", "-S", "63", dev)
        run("ntfs-3g", "-o", "streams_interface=xattr", dev, str(mnt))
    elif fs == "ext4":
        run("mkfs.ext4", "-q", "-L", p["etiquette"], dev)
        run("mount", dev, str(mnt))
    else:
        raise ValueError(fs)


def ecrire(scenario: dict, contenus: Path, mnt: Path) -> None:
    for f in scenario["fichiers"]:
        dest = mnt / f["chemin"]
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(contenus / "fs" / f["chemin"], dest)
    for fl in scenario.get("flux", []):
        os.setxattr(mnt / fl["chemin"], "user." + fl["nom"], fl["texte"].encode("utf-8"))
    for i, c in enumerate(scenario.get("corbeille", [])):
        d = mnt / c["dossier"]
        d.mkdir(parents=True, exist_ok=True)
        data = (contenus / "corbeille" / f"{i}.bin").read_bytes()
        (d / f"$R{c['suffixe']}{c['extension']}").write_bytes(data)
        (d / f"$I{c['suffixe']}{c['extension']}").write_bytes(
            info_recyclebin(c["chemin_origine"], len(data), c["supprime_le"]))
    os.sync()
    # Dates en dernier : écrire un flux NTFS modifie la date du fichier.
    for f in scenario["fichiers"]:
        t = epoch_ns(f["mtime"])
        os.utime(mnt / f["chemin"], ns=(t, t))
    os.sync()
    for f in scenario["fichiers"]:
        if f["sort"] in ("supprime", "ecrase"):
            os.remove(mnt / f["chemin"])
    os.sync()


def ecraser(dev: str, scenario: dict, contenus: Path) -> dict:
    """Met à zéro EFFACEMENT du contenu de chaque fichier « ecrase », dans les blocs libres."""
    off, size = EFFACEMENT
    wiped = {}
    with open(dev, "r+b") as f:
        data = f.read()
        for fi in scenario["fichiers"]:
            if fi["sort"] != "ecrase":
                continue
            needle = (contenus / "fs" / fi["chemin"]).read_bytes()[off : off + size]
            hits = [m.start() for m in re.finditer(re.escape(needle), data)]
            assert len(hits) == 1, f"{fi['chemin']} : {len(hits)} emplacement(s) du contenu trouvés"
            f.seek(hits[0])
            f.write(b"\0" * size)
            wiped[fi["chemin"]] = {"octet_partition": hits[0], "taille": size}
        f.flush()
        os.fsync(f.fileno())
    return wiped


FLS = re.compile(r"^(?P<type>[-a-z]/[-a-z]) (?P<del>\* )?(?P<inode>[\d-]+)(?P<realloc>\(realloc\))?:\t(?P<path>.*)$")


def tsk_references(img: Path, scenario: dict, out: Path) -> dict:
    d = out / "tsk"
    d.mkdir(exist_ok=True)
    (d / "mmls.txt").write_text(run("mmls", str(img)), encoding="utf-8")
    refs = {"version": run("mmls", "-V").strip().splitlines()[0], "partitions": []}
    for p in scenario["disque"]["partitions"]:
        start = str(p["debut"])
        fsstat = run("fsstat", "-o", start, str(img))
        fstype = re.search(r"File System Type: (.+)", fsstat).group(1).strip()
        fls = subprocess.run(["fls", "-r", "-p", "-o", start, str(img)], capture_output=True, check=True).stdout
        fls = fls.decode("utf-8", errors="surrogateescape")
        (d / f"p{start}.fls.txt").write_text(fls, encoding="utf-8", errors="surrogateescape")
        entries = []
        for line in fls.splitlines():
            m = FLS.match(line)
            if not m:
                continue
            e = {"type": m["type"], "supprime": bool(m["del"]), "inode": m["inode"], "realloc": bool(m["realloc"]),
                 "chemin": m["path"]}  # fmt: skip
            if e["type"].endswith("/r") and e["supprime"]:
                r = subprocess.run(["icat", "-o", start, str(img), e["inode"]], capture_output=True)
                e["icat"] = {"code": r.returncode, "taille": len(r.stdout), "sha256": sha256(r.stdout)}
            elif e["type"].endswith("/r"):
                r = subprocess.run(["icat", "-o", start, str(img), e["inode"]], capture_output=True, check=True)
                e["icat"] = {"code": 0, "taille": len(r.stdout), "sha256": sha256(r.stdout)}
            entries.append(e)
        refs["partitions"].append({"debut": p["debut"], "systeme": fstype, "entrees": entries})
    (d / "references.json").write_text(json.dumps(refs, indent=1, ensure_ascii=False), encoding="utf-8")
    return refs


def meme_nom(tsk_path: str, voulu: str, fat: bool) -> bool:
    a, b = tsk_path.casefold(), voulu.casefold()
    if a == b:
        return True
    if not fat or len(a) != len(b):
        return False
    ad, _, an = a.rpartition("/")
    bd, _, bn = b.rpartition("/")
    return ad == bd and an[1:] == bn[1:]


def etape_image(scenario: dict, out: Path) -> None:
    contenus = out / "contenus"
    manifest = json.loads((out / "contenus.json").read_text(encoding="utf-8"))
    disque = scenario["disque"]
    sid = scenario["id"]
    img = out / f"{sid}.raw"
    img.unlink(missing_ok=True)
    with open(img, "wb") as f:
        f.truncate(disque["taille_mio"] * 1024 * 1024)
    creer_table(img, disque)
    mnt = Path(tempfile.mkdtemp())
    wiped = {}
    for p in disque["partitions"]:
        dev = partition_loop(img, p["debut"], p["secteurs"])
        try:
            formater_et_monter(dev, p, mnt)
            try:
                ecrire(scenario, contenus, mnt)
            finally:
                run("umount", str(mnt))
            wiped.update(ecraser(dev, scenario, contenus))
        finally:
            run("losetup", "-d", dev)
    raw_sha = sha256(img.read_bytes())

    remise = out / "remise"
    if remise.exists():
        shutil.rmtree(remise)
    remise.mkdir()
    if disque["format_remis"] == "e01":
        dossier = scenario["dossier"]
        run("ewfacquire", "-u", "-q", "-t", str(remise / sid), "-c", "best", "-f", "encase6", "-d", "sha1",
            "-C", dossier["numero"], "-D", scenario["titre"], "-e", "Formation ARGUS DF", "-E", dossier["scelle"],
            "-N", "Image d'exercice générée par make_scenario.py", "-m", "removable", "-M", "physical",
            str(img))  # fmt: skip
    else:
        shutil.copyfile(img, remise / f"{sid}.raw")

    refs = tsk_references(img, scenario, out)
    verite = {
        "scenario": sid,
        "avertissement": "Vérité terrain : ne jamais la remettre au candidat.",
        "genere_le": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "image": {"brute": img.name, "sha256": raw_sha, "remise": sorted(p.name for p in remise.iterdir())},
        "tsk": refs["version"],
        "ecrase": wiped,
        "fichiers": {},
        "reponses": {},
    }
    verite["fichiers"] = constater_fichiers(scenario, manifest, refs, img)
    for q in scenario["questions"]:
        if q["type"] != "humain":
            verite["reponses"][q["id"]] = reponse_attendue(q, scenario, manifest, refs, verite, img)
    (out / "verite-terrain.json").write_text(json.dumps(verite, indent=1, ensure_ascii=False), encoding="utf-8")
    for root, _, files in os.walk(out):
        os.chmod(root, 0o755)
        for name in files:
            os.chmod(os.path.join(root, name), 0o644)
    print(json.dumps(verite["reponses"], indent=1, ensure_ascii=False))


def constater_fichiers(scenario: dict, manifest: dict, refs: dict, img: Path) -> dict:
    """État de chaque fichier du scénario selon TSK, confronté à l'intention du scénario."""
    part = refs["partitions"][0]
    fat = scenario["disque"]["partitions"][0]["systeme"] == "fat32"
    raw = img.read_bytes()
    constat = {}
    for f in scenario["fichiers"]:
        voulu = manifest["fichiers"][f["chemin"]]
        supprime = f["sort"] != "conserve"
        cands = [e for e in part["entrees"]
                 if e["type"].endswith("/r") and e["supprime"] == supprime and meme_nom(e["chemin"], f["chemin"], fat)]  # fmt: skip
        c = {"sort": f["sort"], "sha256": voulu["sha256"], "taille": voulu["taille"]}
        if not cands:
            assert supprime, f"{f['chemin']} : absent de fls alors qu'il est conservé"
            c.update(etat="non_liste", chemin_tsk=None)
        else:
            e = cands[0]
            c.update(chemin_tsk=e["chemin"], inode=e["inode"])
            icat = e["icat"]
            if not supprime:
                assert icat["sha256"] == voulu["sha256"], f"{f['chemin']} : icat ne relit pas le contenu écrit"
                c["etat"] = "present"
            elif icat["sha256"] == voulu["sha256"]:
                c["etat"] = "intact"
            elif icat["taille"] == 0:
                c["etat"] = "metadonnees_seules"
            else:
                c["etat"] = "partiel"
        if supprime:
            content = (Path(img).parent / "contenus" / "fs" / f["chemin"]).read_bytes()
            c["contenu_intact_sur_disque"] = content in raw
            # Concordance avec l'intention : un fichier écrasé ne peut pas être relu intact,
            # un fichier simplement supprimé doit l'être si ses métadonnées le décrivent encore.
            if f["sort"] == "ecrase":
                assert c["etat"] != "intact" and not c["contenu_intact_sur_disque"], f"{f['chemin']} : pas écrasé"
            else:
                assert c["contenu_intact_sur_disque"], f"{f['chemin']} : contenu supprimé introuvable sur le disque"
                assert c["etat"] in ("intact", "metadonnees_seules", "non_liste"), f"{f['chemin']} : {c['etat']}"
        constat[f["chemin"]] = c
    return constat


def reponse_attendue(q: dict, scenario: dict, manifest: dict, refs: dict, verite: dict, img: Path) -> dict:
    cle = q["cle"]
    nom = cle["nom"]
    fichiers = verite["fichiers"]
    fat = scenario["disque"]["partitions"][0]["systeme"] == "fat32"
    spec = {f["chemin"]: f for f in scenario["fichiers"]}
    if nom == "image_sha256":
        return {"attendu": verite["image"]["sha256"]}
    if nom == "fichier_remis_sha256":
        h = hashlib.sha256()
        for name in verite["image"]["remise"]:  # segments E01 dans l'ordre (.E01, .E02...)
            h.update((img.parent / "remise" / name).read_bytes())
        return {"attendu": h.hexdigest()}
    if nom == "e01_md5_support":
        return {"attendu": hashlib.md5(img.read_bytes()).hexdigest()}
    if nom == "systeme":
        return {"attendu": refs["partitions"][cle["partition"]]["systeme"]}
    if nom == "debut_partition":
        return {"attendu": scenario["disque"]["partitions"][cle["partition"]]["debut"]}
    if nom == "constante":
        return {"attendu": cle["valeur"]}
    if nom == "extension_trompeuse":
        types = {"texte": "texte", "zip": "zip", "pdf": "pdf", "docx": "docx", "png": "png", "jpeg": "jpeg",
                 "csv_clients": "texte", "journal_apache": "texte"}  # fmt: skip
        attendu = {f["chemin"]: types[f["contenu"]["type"]] for f in scenario["fichiers"] if f.get("trompeur")}
        # Les $I de la corbeille portent l'extension du document mais pas son contenu : les citer n'est pas une faute.
        tolerer = [f"{c['dossier']}/$I{c['suffixe']}{c['extension']}" for c in scenario.get("corbeille", [])]
        return {"attendu": attendu, "tolerer": tolerer}
    if nom == "exif":
        return {"attendu": spec[cle["chemin"]]["contenu"]["exif"][cle["champ"]]}
    if nom in ("etats_supprimes", "sha256_intacts"):
        prefixe = cle.get("prefixe", "")
        sel = {k: v for k, v in fichiers.items() if v["sort"] != "conserve" and k.startswith(prefixe)}
        if nom == "etats_supprimes":
            attendu = {k: v["etat"] for k, v in sel.items() if v["etat"] != "non_liste"}
        else:
            attendu = {k: v["sha256"] for k, v in sel.items() if v["etat"] == "intact"}
        return {"attendu": attendu, "premier_caractere_libre": fat}
    if nom == "etat_supprime":
        return {"attendu": fichiers[cle["chemin"]]["etat"]}
    if nom == "flux":
        fl = next(x for x in scenario["flux"] if x["chemin"] == cle["chemin"] and x["nom"] == cle["flux"])
        return {"attendu": re.search(cle["motif"], fl["texte"], re.M).group(1)}
    if nom == "corbeille_chemin":
        return {"attendu": scenario["corbeille"][cle["index"]]["chemin_origine"]}
    if nom == "corbeille_date":
        return {"attendu": scenario["corbeille"][cle["index"]]["supprime_le"]}
    if nom == "mtime":
        return {"attendu": spec[cle["chemin"]]["mtime"]}
    if nom == "ordre":
        def when(ev: dict) -> str:
            if "mtime" in ev:
                return spec[ev["mtime"]]["mtime"]
            return scenario["corbeille"][ev["corbeille"]]["supprime_le"]

        evs = cle["evenements"]
        return {"attendu": sorted(evs, key=lambda k: when(evs[k]))}
    if nom == "entree_mft":
        return {"attendu": int(fichiers[cle["chemin"]]["inode"].split("-")[0])}
    if nom in ("motif", "ligne"):
        content = (img.parent / "contenus" / "fs" / cle["chemin"]).read_text(encoding="utf-8")
        if nom == "motif":
            return {"attendu": re.search(cle["motif"], content, re.M).group(1)}
        return {"attendu": next(line for line in content.splitlines() if cle["contient"] in line)}
    if nom == "carving_sha256":
        assert fichiers[cle["chemin"]]["contenu_intact_sur_disque"], cle["chemin"]
        return {"attendu": fichiers[cle["chemin"]]["sha256"]}
    if nom == "zip_noms":
        return {"attendu": manifest["fichiers"][cle["chemin"]]["zip_noms"]}
    if nom == "carving_intact":
        return {"attendu": "oui" if fichiers[cle["chemin"]]["contenu_intact_sur_disque"] else "non"}
    raise ValueError(f"clé inconnue : {nom}")


ENCART_EXAMEN = """> **Sujet d'examen du candidat {candidat}** · variante {variante} · durée {duree_min} min.
>
> 1. Ouvrez la session : `argus-df examen commencer <sujet>`. Transmettez au surveillant le code
>    de début qui s'affiche : l'épreuve commence à cet instant (`argus-df examen etat <sujet>`
>    donne le temps restant).
> 2. Vos constatations ont la forme du fichier de réponses décrit plus bas, mais ne se déposent
>    pas avec `argus-df exercice` : scellez votre rendu avec
>    `argus-df examen terminer <sujet> constatations.json --vers rendu/ --rapport <PDF> --rapport <JSON> --rapport <signature>`.
> 3. Transmettez aussitôt au surveillant le code de fin. Remettez le dossier `rendu/` entier ;
>    il ne se modifie plus.
"""


def _argus():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


def etape_paquet(scenario: dict, sdir: Path, out: Path, examen: dict | None = None) -> None:
    _argus()
    from argus.formation import paquet

    verite = json.loads((out / "verite-terrain.json").read_text(encoding="utf-8"))
    remise = sorted((out / "remise").iterdir())
    enonce = sdir / "enonce.md"
    if examen:
        enonce = out / "enonce-examen.md"
        titre, _, reste = (sdir / "enonce.md").read_text(encoding="utf-8").partition("\n")
        with open(enonce, "w", encoding="utf-8", newline="\n") as f:
            f.write(titre + "\n\n" + ENCART_EXAMEN.format(variante=scenario.get("variante", "-"), **examen) + reste)
    cle = paquet.nouvelle_cle()
    m = paquet.empaqueter(scenario, verite, enonce, remise, out / "paquet", cle, examen)
    (out / "cle-de-correction.txt").write_text(paquet.cle_en_texte(cle) + "\n", encoding="utf-8")
    nature = f"sujet d'examen du candidat {examen['candidat']}" if examen else "exercice"
    print(f"Paquet {scenario['id']} ({nature}) : {len(m['fichiers'])} fichier(s), vérité terrain chiffrée ; "
          "clé dans cle-de-correction.txt")  # fmt: skip


def etape_secret(dest: Path) -> None:
    _argus()
    from argus.formation import variante

    if dest.exists():
        raise SystemExit(f"{dest} existe déjà : un secret ne s'écrase pas (les sujets déjà tirés en dépendent).")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(variante.secret_en_texte(variante.nouveau_secret()) + "\n", encoding="utf-8")
    print(f"Secret des variantes écrit dans {dest} : à garder par le formateur, jamais remis aux candidats.")


def etape_variante(scenario: dict, sdir: Path, dest: Path, secret: Path, candidat: str) -> None:
    _argus()
    from argus.formation import variante

    g = variante.graine(variante.lire_secret(secret.read_text(encoding="utf-8")), scenario["id"], candidat)
    sujet, enonce = variante.deriver(scenario, (sdir / "enonce.md").read_text(encoding="utf-8"), g)
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "scenario.json").write_text(json.dumps(sujet, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    with open(dest / "enonce.md", "w", encoding="utf-8", newline="\n") as f:
        f.write(enonce)
    sorts = ", ".join(f"{Path(f['chemin']).name} {f['sort']}" for f in sujet["fichiers"] if f["sort"] != "conserve")
    print(f"Variante {sujet['variante']} de {scenario['id']} pour {candidat} : {sorts}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="etape", required=True)
    for nom in ("contenus", "image", "paquet"):
        sp = sub.add_parser(nom)
        sp.add_argument("scenario", type=Path, help="dossier du scénario (scenario.json, enonce.md)")
        sp.add_argument("sortie", type=Path)
        if nom == "paquet":
            sp.add_argument("--examen", metavar="CANDIDAT", help="sujet d'examen nominatif (EF-73)")
            sp.add_argument("--duree-min", type=int, default=480, help="durée de l'épreuve, en minutes")
    sp = sub.add_parser("secret")
    sp.add_argument("fichier", type=Path)
    sp = sub.add_parser("variante")
    sp.add_argument("scenario", type=Path)
    sp.add_argument("sortie", type=Path, help="dossier où écrire le scénario et l'énoncé de la variante")
    sp.add_argument("--secret", type=Path, required=True)
    sp.add_argument("--candidat", required=True)
    args = parser.parse_args()

    if args.etape == "secret":
        etape_secret(args.fichier)
        return
    scenario = json.loads((args.scenario / "scenario.json").read_text(encoding="utf-8"))
    out = args.sortie
    if args.etape == "variante":
        etape_variante(scenario, args.scenario, out, args.secret, args.candidat)
        return
    out.mkdir(parents=True, exist_ok=True)
    if args.etape == "contenus":
        etape_contenus(scenario, out)
        return
    if args.etape == "paquet":
        examen = {"candidat": args.examen, "duree_min": args.duree_min} if args.examen else None
        etape_paquet(scenario, args.scenario, out, examen)
        return
    if os.environ.get("TSK_PREFIX"):
        os.environ["PATH"] = f"{os.environ['TSK_PREFIX']}/bin:{os.environ['PATH']}"
        os.environ["LD_LIBRARY_PATH"] = f"{os.environ['TSK_PREFIX']}/lib:{os.environ.get('LD_LIBRARY_PATH', '')}"
    etape_image(scenario, out)


if __name__ == "__main__":
    main()
