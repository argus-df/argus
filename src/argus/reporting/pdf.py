"""Rendu PDF du rapport (ReportLab), à partir des données rassemblées par services/report.py.

Le PDF ne fait que mettre en page ces données : il est produit sans outil
externe, avec des polices embarquées (Bitstream Vera, fournie par ReportLab),
et en mode « invariant » : les mêmes données donnent le même fichier, octet
pour octet. Un caractère que la police ne sait pas dessiner est écrit sous la
forme [U+XXXX] ; le fichier JSON signé conserve le texte exact.
"""

from __future__ import annotations

import io
import os
from functools import cache
from xml.sax.saxutils import escape

import reportlab
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

FONTS = os.path.join(os.path.dirname(reportlab.__file__), "fonts")
BODY, BOLD, ITALIC, MONO = "ArgusVera", "ArgusVera-Bold", "ArgusVera-Italic", "Courier"
INK, MUTED, RULE, BAND = colors.HexColor("#1a2433"), colors.HexColor("#5b6675"), colors.HexColor("#c9d0d9"), colors.HexColor("#eef1f5")
ALERT = colors.HexColor("#9b1c1c")


@cache
def _register() -> frozenset[int]:
    pdfmetrics.registerFont(TTFont(BODY, os.path.join(FONTS, "Vera.ttf")))
    pdfmetrics.registerFont(TTFont(BOLD, os.path.join(FONTS, "VeraBd.ttf")))
    pdfmetrics.registerFont(TTFont(ITALIC, os.path.join(FONTS, "VeraIt.ttf")))
    pdfmetrics.registerFontFamily(BODY, normal=BODY, bold=BOLD, italic=ITALIC, boldItalic=BOLD)
    return frozenset(TTFont("_probe", os.path.join(FONTS, "Vera.ttf")).face.charToGlyph)


def safe(value) -> str:
    """Texte prêt pour un Paragraph : XML échappé, caractères sans glyphe écrits [U+XXXX]."""
    covered = _register()
    text = "" if value is None else str(value)
    out = "".join(c if ord(c) in covered or c in "\n\t" else f"[U+{ord(c):04X}]" for c in text)
    return escape(out).replace("\n", "<br/>")


def _styles() -> dict[str, ParagraphStyle]:
    _register()
    base = ParagraphStyle("base", fontName=BODY, fontSize=8.5, leading=11, textColor=INK)
    return {
        "body": base,
        "small": ParagraphStyle("small", parent=base, fontSize=7, leading=8.6),
        "cell": ParagraphStyle("cell", parent=base, fontSize=7, leading=8.6),
        "mono": ParagraphStyle("mono", parent=base, fontName=MONO, fontSize=6.6, leading=8.2),
        "muted": ParagraphStyle("muted", parent=base, textColor=MUTED, fontSize=7.5, leading=9.5),
        "title": ParagraphStyle("title", parent=base, fontName=BOLD, fontSize=18, leading=22, alignment=TA_CENTER, spaceAfter=4),
        "subtitle": ParagraphStyle("subtitle", parent=base, fontSize=10, leading=13, alignment=TA_CENTER, textColor=MUTED),
        "h1": ParagraphStyle("h1", parent=base, fontName=BOLD, fontSize=12.5, leading=16, spaceBefore=10, spaceAfter=5),
        "h2": ParagraphStyle("h2", parent=base, fontName=BOLD, fontSize=10, leading=13, spaceBefore=8, spaceAfter=3),
        "h3": ParagraphStyle("h3", parent=base, fontName=BOLD, fontSize=8.5, leading=11, spaceBefore=6, spaceAfter=2),
        "alert": ParagraphStyle("alert", parent=base, textColor=ALERT),
    }


class _NumberedCanvas(rl_canvas.Canvas):
    """Pied de page « page X sur Y » : les pages sont mises de côté puis numérotées à la fin."""

    footer_text = ""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._pages = []

    def showPage(self):  # noqa: N802 (API ReportLab)
        self._pages.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._pages)
        for state in self._pages:
            self.__dict__.update(state)
            self.setFont(BODY, 7)
            self.setFillColor(MUTED)
            self.drawString(18 * mm, 10 * mm, self.footer_text)
            self.drawRightString(A4[0] - 18 * mm, 10 * mm, f"page {self._pageNumber} sur {total}")
            self.setStrokeColor(RULE)
            self.line(18 * mm, 13 * mm, A4[0] - 18 * mm, 13 * mm)
            super().showPage()
        super().save()


def _table(rows: list[list], widths: list[float], header: bool = True, mono_cols: tuple[int, ...] = ()) -> Table:
    st = _styles()
    data = []
    for r, row in enumerate(rows):
        cells = []
        for c, value in enumerate(row):
            if r == 0 and header:
                cells.append(Paragraph(f"<b>{safe(value)}</b>", st["cell"]))
            else:
                cells.append(Paragraph(safe(value), st["mono"] if c in mono_cols else st["cell"]))
        data.append(cells)
    table = Table(data, colWidths=[w * mm for w in widths], repeatRows=1 if header else 0)
    style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.25, RULE),
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, -1), 2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
    ]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), BAND))
    table.setStyle(TableStyle(style))
    return table


def _pairs(pairs: list[tuple[str, object]], mono: tuple[str, ...] = ()) -> Table:
    st = _styles()
    data = [
        [Paragraph(f"<b>{safe(k)}</b>", st["cell"]), Paragraph(safe(v), st["mono"] if k in mono else st["cell"])]
        for k, v in pairs
    ]
    table = Table(data, colWidths=[46 * mm, 128 * mm])
    table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.25, RULE),
        ("LEFTPADDING", (0, 0), (-1, -1), 3), ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
    ]))  # fmt: skip
    return table


def _yes(value) -> str:
    return {True: "oui", False: "non", None: "—"}.get(value, str(value))


# --- Sections ------------------------------------------------------------------------------


def _cover(d: dict, st) -> list:
    r, c = d["rapport"], d["dossier"]
    out = [
        Spacer(1, 18 * mm),
        Paragraph("Rapport d'expertise numérique", st["title"]),
        Paragraph(safe(f"Dossier {c['numero']} — {c['titre']}"), st["subtitle"]),
        Spacer(1, 10 * mm),
        _pairs([
            ("Rapport", r["numero"]),
            ("Établi le (UTC)", r["genere_le"]),
            ("Par", f"{r['auteur']['nom']} ({r['auteur']['identifiant']}), {r['auteur']['niveau']}"),
            ("Service", c["service"] or "—"),
            ("Référence", c["reference"] or "—"),
            ("État du dossier", c["etat"]),
            ("Preuves", ", ".join(p["label"] for p in d["preuves"]) or "aucune"),
        ]),
        Spacer(1, 6 * mm),
        Paragraph(safe(r["signature"]), st["muted"]),
        Spacer(1, 3 * mm),
        Paragraph(safe(r["lecture"]), st["muted"]),
    ]
    if d["journal"]["problemes"]:
        out += [Spacer(1, 4 * mm), Paragraph(safe("ALERTE : le journal d'audit n'est pas intègre. " + " ; ".join(d["journal"]["problemes"])), st["alert"])]
    team = [["Membre", "Niveau", "Affecté le", "Fin"]] + [
        [f"{m['nom']} ({m['identifiant']})", m["niveau"], m["depuis"], m["fin"] or "—"] for m in c["equipe"]
    ]
    out += [Paragraph("Équipe affectée", st["h2"]), _table(team, [62, 40, 44, 28])]
    return out


def _evidence(d: dict, st) -> list:
    out = [PageBreak(), Paragraph("1. Preuves et empreintes", st["h1"])]
    for p in d["preuves"]:
        out.append(KeepTogether([
            Paragraph(safe(f"{p['label']} — scellé {p['scelle']}"), st["h2"]),
            _pairs([
                ("Description", p["description"] or "—"), ("Saisie", f"{p['saisi_par'] or '—'}, {p['saisi_le'] or '—'}"),
                ("Fichier(s)", "\n".join(p["fichiers"])), ("Format", p["format"]), ("Taille", f"{p['taille']} octets"),
                ("SHA-256", p["sha256"]), ("SHA-512", p["sha512"]),
                ("MD5 inscrit dans l'E01", p["ewf_md5"] or "—"), ("SHA-1 inscrit dans l'E01", p["ewf_sha1"] or "—"),
                ("Enregistrée", f"{p['ajoutee_par']}, {p['ajoutee_le']}"), ("Dernière vérification", p["verifiee_le"] or "—"),
                ("État", p["etat"]),
            ], mono=("SHA-256", "SHA-512", "MD5 inscrit dans l'E01", "SHA-1 inscrit dans l'E01")),
        ]))  # fmt: skip
    return out


def _tools(d: dict, st) -> list:
    rows = [["Outil", "Version", "Rôle"]] + [[t["nom"], t["version"], t["role"]] for t in d["outils"]]
    return [Paragraph("2. Outils et versions", st["h1"]), _table(rows, [40, 40, 94])]


def _results(d: dict, st) -> list:
    out = [PageBreak(), Paragraph("3. Résultats", st["h1"])]
    for res in d["resultats"]:
        out.append(Paragraph(safe(f"Preuve {res['preuve']}"), st["h2"]))
        a = res["analyse"]
        if a is None:
            out.append(Paragraph("Preuve non analysée : aucun résultat.", st["muted"]))
            continue
        out.append(Paragraph(safe(
            f"Analyse {a['id']} par {a['par']}, du {a['debut']} au {a['fin']}. Empreinte de l'image recalculée avant "
            f"l'analyse : {a['sha256_verifie']} ({'identique' if a['concordance'] else 'DIFFÉRENTE'} de l'enregistrement). "
            f"Table de partitions : {a['table'] or 'aucune'}. {a['entrees']} entrées indexées, "
            f"{a['fichiers']} fichiers réguliers, {a['supprimes']} entrées supprimées."
        ), st["body"]))  # fmt: skip
        parts = [["N°", "Début", "Longueur", "Description", "Système", "Heure locale"]] + [
            [p["numero"], p["debut"], p["longueur"], p["description"], p["systeme"] or p["erreur"] or "—", _yes(p["heure_locale"])]
            for p in a["partitions"]
        ]
        out += [Paragraph("Partitions", st["h3"]), _table(parts, [10, 22, 22, 62, 38, 20])]
        if a["extensions_incoherentes"]:
            rows = [["Partition", "Chemin", "Extension", "Type réel"]] + [
                [x["partition"], x["chemin"], x["extension"], x["type_reel"]] for x in a["extensions_incoherentes"]
            ]
            out += [Paragraph("Extensions trompeuses", st["h3"]), _table(rows, [16, 98, 24, 36])]
        if a["gps"]:
            rows = [["Chemin", "Appareil", "Latitude", "Longitude", "Date de prise"]] + [
                [g["chemin"], g["appareil"], g["latitude"], g["longitude"], g["date"]] for g in a["gps"]
            ]
            out += [Paragraph("Photographies géolocalisées (EXIF)", st["h3"]), _table(rows, [56, 38, 22, 22, 36])]
        r = res["recuperation"]
        if r is None:
            out.append(Paragraph("Récupération non lancée sur cette analyse.", st["muted"]))
        else:
            out.append(Paragraph(safe(f"Récupération {r['id']} par {r['par']}, le {r['fin']}."), st["h3"]))
            if r["supprimes"]:
                rows = [["Part.", "Chemin", "État", "Confiance", "Motif"]] + [
                    [x["partition"], x["chemin"], x["etat"].replace("_", " "), x["confiance"] or "—", x["motif"]]
                    for x in r["supprimes"]
                ]
                out += [Paragraph("Fichiers supprimés (métadonnées du système de fichiers)", st["h3"]),
                        _table(rows, [10, 46, 26, 16, 76])]  # fmt: skip
            if r["carving"]:
                rows = [["Id", "Type", "État", "Confiance", "Octet", "Taille", "SHA-256"]] + [
                    [x["id"], x["type"], x["etat"], x["confiance"], x["octet"], x["taille"], x["sha256"]] for x in r["carving"]
                ]
                out += [Paragraph("Objets retrouvés par carving", st["h3"]), _table(rows, [10, 14, 16, 16, 24, 18, 76], mono_cols=(6,))]
            if r["corbeille"]:
                rows = [["Mis à la corbeille le (UTC)", "Chemin d'origine", "Taille", "Contenu ($R)"]] + [
                    [x["supprime_le"], x["chemin_origine"], x["taille"], x["contenu"] or "absent"] for x in r["corbeille"]
                ]
                out += [Paragraph("Corbeille Windows", st["h3"]), _table(rows, [38, 76, 18, 42])]
    t = d["chronologie"]
    out.append(Paragraph("Chronologie", st["h2"]))
    if t is None:
        out.append(Paragraph("Chronologie non construite.", st["muted"]))
    else:
        out.append(Paragraph(safe(
            f"Chronologie {t['id']} construite le {t['construite_le']} : {t['evenements']} événements "
            f"({', '.join(f'{k} {v}' for k, v in sorted(t['par_source'].items()))}), du {t['premier']} au {t['dernier']} (UTC). "
            f"Fuseau d'affichage : {t['fuseau']}. Heures FAT et exFAT lues dans le fuseau {t['fuseau_source']}."
        ), st["body"]))  # fmt: skip
        if t["faits"]:
            rows = [[f"Date ({t['fuseau']})", "macb", "Source", "Preuve", "Chemin"]] + [
                [e["date"], e["macb"], e["source"], e["preuve"], e["chemin"]] for e in t["faits"]
            ]
            out += [Paragraph(safe(f"Suppressions et mises à la corbeille ({len(t['faits'])} événements)"), st["h3"]),
                    _table(rows, [40, 12, 20, 14, 88])]  # fmt: skip
    return out


def _limits(d: dict, st) -> list:
    out = [PageBreak(), Paragraph("4. Limites et erreurs de lecture", st["h1"])]
    for item in d["limites"]:
        out.append(Paragraph(safe(f"• {item}"), st["body"]))
    out.append(Paragraph("Erreurs de lecture", st["h2"]))
    errors = [(e["preuve"], msg) for e in d["erreurs_de_lecture"] for msg in e["erreurs"]]
    if not errors:
        out.append(Paragraph("Aucune erreur de lecture.", st["body"]))
    else:
        out.append(_table([["Preuve", "Erreur"]] + [list(e) for e in errors], [18, 156]))
    return out


def _reproduction(d: dict, st) -> list:
    rep = d["reproduction"]
    out = [Paragraph("5. Paramètres de reproduction", st["h1"]), Paragraph(safe(rep["principe"]), st["body"])]
    for step in rep["etapes"]:
        out.append(Paragraph(safe(step["titre"]), st["h3"]))
        out.append(Paragraph(safe(step["commande"]), st["mono"]))
        if step["parametres"]:
            out.append(_pairs([(k, v) for k, v in step["parametres"].items()], mono=tuple(step["parametres"])))
    return out


def _journal(d: dict, st) -> list:
    j = d["journal"]
    out = [PageBreak(), Paragraph("6. Opérations issues du journal d'audit", st["h1"])]
    status = "intègre" if not j["problemes"] else "NON INTÈGRE"
    out.append(Paragraph(safe(
        f"Chaîne du journal vérifiée à l'établissement du rapport : {status} ({j['entrees']} entrées, dernière entrée "
        f"{j['tete_seq']}, empreinte {j['tete_hash']}). Les {len(j['operations'])} opérations du dossier sont listées ci-dessous."
    ), st["body"] if not j["problemes"] else st["alert"]))  # fmt: skip
    rows = [["N°", "Date (UTC)", "Acteur", "Action", "Résultat", "Détail"]] + [
        [o["seq"], o["date"], o["acteur"], o["action"], o["resultat"], o["detail"]] for o in j["operations"]
    ]
    out.append(_table(rows, [9, 37, 15, 30, 14, 69]))
    return out


def _closing(d: dict, st) -> list:
    r = d["rapport"]
    return [
        Spacer(1, 6 * mm),
        Paragraph("Signature", st["h2"]),
        Paragraph(safe(
            f"Rapport {r['numero']} établi et signé par {r['auteur']['nom']} ({r['auteur']['niveau']}) le {r['genere_le']}. "
            f"{r['signature']}"
        ), st["body"]),
    ]  # fmt: skip


def render(data: dict) -> bytes:
    """Rendu du rapport ; mêmes données, même fichier."""
    st = _styles()
    buffer = io.BytesIO()
    r = data["rapport"]
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=18 * mm,
        title=f"Rapport {r['numero']}", author=r["auteur"]["nom"], subject=f"Dossier {data['dossier']['numero']}",
        creator=f"ARGUS DF {r['argus']}", invariant=1,
    )  # fmt: skip
    story = (
        _cover(data, st) + _evidence(data, st) + _tools(data, st) + _results(data, st)
        + _limits(data, st) + _reproduction(data, st) + _journal(data, st) + _closing(data, st)
    )  # fmt: skip

    class Canvas(_NumberedCanvas):
        footer_text = f"ARGUS DF — rapport {r['numero']} — dossier {data['dossier']['numero']}"

    doc.build(story, canvasmaker=Canvas)
    return buffer.getvalue()
