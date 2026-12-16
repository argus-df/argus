"""Vérité terrain des images NIST CFReDS « Deleted File Recovery », tirée du document du NIST.

    uv run python scripts/nist_dfr_truth.py setup-july-10-2012.pdf validation/nist-dfr/verite-terrain.json

Source : https://cfreds-archive.nist.gov/dfr-images/setup-july-10-2012.pdf (« image layout
document »). Pour chaque image retenue, le script relève :

- la table de partitions (secteurs absolus de l'image) ;
- les fichiers supprimés, partition par partition, avec leur vrai nom (section « Steps to
  Create ») et leur taille (table « Deleted files ») ;
- leurs secteurs d'origine (« Sector List », complétée par « Layout History » quand la liste
  est abrégée) ;
- le nombre de secteurs encore intacts (« File: <nom> <total> <intacts> ») et les recouvrements ;
- les fichiers dont le NIST dit que les métadonnées ont disparu.

Chaque image est contrôlée contre les décomptes du NIST (« N files deleted », ligne « Summary ») :
une incohérence arrête le script au lieu de produire une vérité terrain douteuse.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import unicodedata
from pathlib import Path

PDF_URL = "https://cfreds-archive.nist.gov/dfr-images/setup-july-10-2012.pdf"
IMAGES = ["fat-01", "fat-02", "fat-04", "fat-07", "ntfs-01", "ntfs-04", "ntfs-07", "ext-01", "ext-07", "xfat-01"]
CASES = {"01": "DFR-01", "02": "DFR-02", "04": "DFR-04", "07": "DFR-07"}

RANGE = re.compile(r"(\d+)\s*-\s*(\d+)")


def pdf_text(pdf: Path) -> list[tuple[int, str]]:
    from pypdf import PdfReader

    return [(i + 1, page.extract_text() or "") for i, page in enumerate(PdfReader(str(pdf)).pages)]


def clean_lines(pages: list[tuple[int, str]]) -> list[tuple[int, str]]:
    out = []
    for number, text in pages:
        for line in text.splitlines():
            line = unicodedata.normalize("NFC", line).strip()
            if not line or line.startswith("Last save "):
                continue
            out.append((number, line))
    return out


def sections(lines: list[tuple[int, str]]) -> dict[str, list[tuple[int, str]]]:
    heads = [(i, m.group(1)) for i, (_, line) in enumerate(lines) if (m := re.fullmatch(r"\d+ Test Image ([a-z0-9-]+)", line))]
    found = {}
    for k, (i, name) in enumerate(heads):
        end = heads[k + 1][0] if k + 1 < len(heads) else len(lines)
        found.setdefault(name, lines[i:end])  # la table des matières n'a pas cette forme
    return found


def split_names(text: str) -> list[str]:
    tokens = text.split()
    names: list[str] = []
    for tok in tokens:
        if names and names[-1].endswith("."):  # « پکوڑا. txt3 » : coupure du PDF
            names[-1] += tok
        else:
            names.append(tok)
    return [n.rstrip(")") for n in names]


def key(name: str) -> str:
    return unicodedata.normalize("NFC", re.sub(r"\s+", "", name)).casefold()


def ranges(text: str) -> list[list[int]]:
    return [[int(a), int(b)] for a, b in RANGE.findall(text)]


def parse(name: str, lines: list[tuple[int, str]]) -> dict:
    texts = [line for _, line in lines]
    pages = sorted({p for p, _ in lines})

    partitions = []
    for line in texts:
        m = re.match(r"/dev/sd[a-z](\d+)\s+\*?\s*(\d+)\s+(\d+)\s+\d+\+?\s+([0-9a-f]+)\s+(.+)", line)
        if m:
            partitions.append({"index": int(m.group(1)), "debut": int(m.group(2)), "fin": int(m.group(3)), "type": m.group(5).strip()})
    if not partitions and any("GUID_partition_scheme" in t for t in texts):  # sortie de diskutil (macOS)
        fs = next((t.split("Data", 1)[1].split()[0] for t in texts if "Microsoft Basic Data" in t), "?")
        partitions = [{"index": 1, "debut": None, "fin": None, "type": f"GPT, {fs} (début non indiqué par le NIST)"}]
    if not partitions:
        raise SystemExit(f"{name} : table de partitions introuvable")

    # Étapes : vrais noms, partition, ordre de création et de suppression.
    deleted: list[dict] = []
    translit: dict[str, str] = {}
    part_no = 0
    in_steps = False
    for line in texts:
        if line.startswith("Steps to Create"):
            in_steps = True
            continue
        if in_steps and (re.match(r"(No overwrites|\d+ overwrites?)$", line) or line.startswith("File: ")):
            break
        if not in_steps:
            continue
        if line.startswith("Step Action Files in Partition"):
            part_no += 1
            continue
        m = re.match(r"(\d+) (create|delete|set date/time)\s+(.*)", line)
        if not m:
            continue
        step, action, rest = int(m.group(1)), m.group(2), m.group(3)
        if action == "create" and "=>" in rest:  # « /tmp/Naan.txt3 => नान.txt3) »
            left, right = rest.split("=>", 1)
            translit[key(Path(left.strip()).name)] = split_names(right)[0]
        if action == "delete":
            for n in split_names(rest):
                deleted.append({"nom": n, "partition": part_no, "etape_suppression": step})
    reverse = {key(v): k for k, v in translit.items()}  # vrai nom -> translittération du NIST

    def nist_key(real: str) -> str:
        return reverse.get(key(real), key(real))

    sizes: dict[str, int] = {}
    for line in texts:
        m = re.match(r"(\S+)\s+(\d+)\s+\(\d+\+\d+\)\s+\d+\s+\d+$", line)
        if m:
            sizes[key(Path(m.group(1)).name)] = int(m.group(2))

    sectors_intact: dict[str, tuple[int, int]] = {}
    for line in texts:
        m = re.match(r"File: (\S+) (\d+) (\d+)$", line)
        if m:
            sectors_intact[key(m.group(1))] = (int(m.group(2)), int(m.group(3)))
    summary = next((tuple(map(int, m.groups())) for t in texts if (m := re.match(r"Summary: (\d+) (\d+) (\d+) (\d+)$", t))), None)
    declared = next((int(m.group(1)) for t in texts if (m := re.match(r"(\d+) files? deleted$", t))), None)

    overwrites = []
    for line in texts:
        m = re.match(r"(\S+) x (\S+):\s+overlap\s+-\s+(\d+)\s*-\s*(\d+)", line)
        if m:
            overwrites.append({"supprime": m.group(1), "par": m.group(2), "secteurs": [int(m.group(3)), int(m.group(4))]})

    no_meta: set[str] = set()
    grab = False
    for line in texts:
        if line.startswith("Deleted files without metadata"):
            grab = True
            continue
        if grab:
            if re.match(r"(Layout History|Metadata available|Sector List)", line):
                break
            no_meta.update(key(n) for n in line.split())
    meta_line = next((t for t in texts if " Metadata found " in t), "")

    sector_list: dict[str, list[list[int]]] = {}
    in_list = False
    for line in texts:
        if line == "Sector List":
            in_list = True
            continue
        if in_list:
            m = re.match(r"(\S+)\s+(\d+\s*-\s*\d+(?:,\s*\d+\s*-\s*\d+)*)$", line)
            if m:
                sector_list[key(m.group(1))] = ranges(m.group(2))
            elif re.match(r"\d+ Test Image", line):
                break
    layout: dict[str, list[list[int]]] = {}
    for line in texts:
        m = re.match(r"(\d+) - (\d+) (\S.*)$", line)
        if m and not line.startswith(("/dev", "Disk")):
            for label in set(m.group(3).split()):
                layout.setdefault(label.casefold(), []).append([int(m.group(1)), int(m.group(2))])

    files = []
    for d in deleted:
        nk = nist_key(d["nom"])
        stem = Path(nk).stem
        suffix = re.search(r"(\d)$", nk)
        label = (stem + (suffix.group(1) if suffix and translit else "")).casefold()
        secs = sector_list.get(nk)
        source = "Sector List"
        if secs is None and label in layout:
            secs = sorted(layout[label])
            source = "Layout History"
        total, intact = sectors_intact.get(nk, (None, None))
        size = sizes.get(nk)
        if size is None:
            size = sizes.get(next((k for k in sizes if Path(k).stem.rstrip("0123456789") == stem.rstrip("0123456789")), ""), None)
        files.append({
            "nom": d["nom"],
            "nom_nist": nk if nk != key(d["nom"]) else None,
            "partition": d["partition"],
            "taille": size,
            "secteurs": secs,
            "source_secteurs": source if secs else None,
            "secteurs_total": total,
            "secteurs_intacts": intact,
            "metadonnees": "absentes" if nk in no_meta or key(d["nom"]) in no_meta else "presentes",
            # Paires du NIST (dans l'ordre alphabétique, pas victime d'abord) : fichiers qui partagent des secteurs.
            "recouvrements": sorted({o["par"] if key(o["supprime"]) == key(d["nom"]) else o["supprime"]
                                     for o in overwrites if key(d["nom"]) in (key(o["supprime"]), key(o["par"]))}) or None,
        })

    # Contrôles contre les décomptes du NIST.
    problems = []
    if declared is not None and declared != len(files):
        problems.append(f"{len(files)} suppressions relevées, le NIST en annonce {declared}")
    if summary:
        n, full, partial, over = summary
        if n != len(files):
            problems.append(f"Summary annonce {n} fichiers")
        if partial == 0 and over == 0:  # tous intacts : on peut compléter les lignes « File: » abrégées
            for f in files:
                if f["secteurs_intacts"] is None and f["secteurs"]:
                    count = sum(b - a + 1 for a, b in f["secteurs"])
                    f["secteurs_total"] = f["secteurs_intacts"] = count
                    f["intacts_deduits_du_resume"] = True
        known = [f for f in files if f["secteurs_intacts"] is not None]
        if len(known) == n:
            got = (sum(f["secteurs_intacts"] == f["secteurs_total"] for f in known),
                   sum(0 < f["secteurs_intacts"] < f["secteurs_total"] for f in known),
                   sum(f["secteurs_intacts"] == 0 for f in known))
            if got != (full, partial, over):
                problems.append(f"états relevés {got}, Summary {(full, partial, over)}")
    for f in files:
        if not f["secteurs"]:
            problems.append(f"secteurs introuvables pour {f['nom']}")
        if f["taille"] is None:
            problems.append(f"taille introuvable pour {f['nom']}")
        if f["secteurs_intacts"] is None:
            problems.append(f"secteurs intacts inconnus pour {f['nom']}")
    if problems:
        raise SystemExit(f"{name} : vérité terrain incohérente :\n  " + "\n  ".join(problems))

    for f in files:
        f["attendu"] = ("intact" if f["secteurs_intacts"] == f["secteurs_total"]
                        else "ecrase" if f["secteurs_intacts"] == 0 else "partiel")  # fmt: skip
    return {
        "image": f"dfr-{name.split('-', 1)[1]}-{name.split('-')[0]}",
        "section_nist": name,
        "cas": CASES[name.split("-")[1]],
        "pages_pdf": [pages[0], pages[-1]],
        "partitions": partitions,
        "metadonnees_nist": meta_line,
        "resume_nist": dict(zip(["fichiers", "intacts", "partiels", "ecrases"], summary)) if summary else None,
        "supprimes": files,
    }


def main(pdf: Path, out: Path) -> int:
    lines = clean_lines(pdf_text(pdf))
    found = sections(lines)
    result = {
        "source": PDF_URL,
        "source_sha256": hashlib.sha256(pdf.read_bytes()).hexdigest(),
        "secteur": 512,
        "notes": [
            "Secteurs absolus de l'image (512 octets), relevés dans le document du NIST.",
            "attendu : intact si tous les secteurs d'origine sont encore là, ecrase si aucun, partiel sinon.",
            "metadonnees : « absentes » quand le NIST indique que l'entrée a disparu (réutilisée).",
        ],
        "images": [parse(name, found[name]) for name in IMAGES],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    for img in result["images"]:
        states = [f["attendu"] for f in img["supprimes"]]
        print(f"{img['image']:12} {img['cas']}  {len(states):2} supprimés : "
              f"{states.count('intact')} intacts, {states.count('partiel')} partiels, {states.count('ecrase')} écrasés, "
              f"{sum(f['metadonnees'] == 'absentes' for f in img['supprimes'])} sans métadonnées")  # fmt: skip
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2])))
