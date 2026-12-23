"""Aide-mémoire PDF de toutes les commandes d'ARGUS DF.

    uv run python scripts/make_commandes_pdf.py docs/ARGUS-DF-commandes.pdf

Les commandes, leurs options et leur aide sont lues dans la CLI ; les niveaux requis viennent de
argus.core.authz. Seuls les exemples et l'ordre sont écrits ici. Une commande sans exemple arrête la
génération, et tests/test_commandes_pdf.py contrôle chaque exemple contre la CLI.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

import typer
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import CondPageBreak, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from argus import __version__
from argus.cli.main import app
from argus.core.authz import ADMIN_ACTIONS, CASE_ACTIONS, GLOBAL_ACTIONS, LEVEL_LABELS, Level
from argus.reporting.pdf import BAND, BODY, BOLD, INK, MUTED, RULE, _NumberedCanvas, _register, safe

ACCENT = colors.HexColor("#1f4e79")
LARGEUR = A4[0] - 36 * mm

GROUPES = [
    ("", "Démarrer et se connecter", "L'espace de travail, la session et l'interface graphique."),
    ("user", "Comptes", "Réservé à l'administrateur."),
    ("habilitation", "Habilitations", "L'administrateur atteste qu'une personne est certifiée pour un domaine d'actes sensibles (acquisition)."),
    ("case", "Dossiers d'enquête", "Un dossier, ses affectations et sa clôture à deux personnes."),
    ("evidence", "Preuves, analyse et récupération", "De l'enregistrement d'une image disque à l'extraction d'un fichier."),
    ("acquisition", "Acquisition d'un support", "Copier un disque en image forensique (E01 ou RAW), sous mandat et double validation."),
    ("artefacts", "Artefacts Windows", "Registre (système, clés USB, programmes exécutés, comptes) et navigateurs."),
    ("timeline", "Chronologie", "Les horodatages de toutes les preuves d'un dossier, dans un même fuseau."),
    ("report", "Rapports signés", "Rapport PDF signé Ed25519, vérifiable par un tiers."),
    ("audit", "Journal d'audit", "Chaque opération y est inscrite et chaînée à la précédente."),
    ("exercice", "Formation : exercices", "S'entraîner sur un paquet d'exercice, puis se faire corriger."),
    ("examen", "Formation : examen", "Session chronométrée et rendu scellé pour le candidat, contrôle et notation pour l'examinateur."),
]

# Commande -> (action de argus.core.authz, exemple). Action None : pas d'habilitation, texte affiché à la place.
SANS_SESSION, SESSION = "Sans connexion", "Compte connecté"
COMMANDES: dict[str, tuple[str, str]] = {
    "init": (SANS_SESSION, 'argus-df init --admin admin --nom "Administrateur"'),
    "login": (SANS_SESSION, "argus-df login tech1"),
    "logout": (SESSION, "argus-df logout"),
    "whoami": (SESSION, "argus-df whoami"),
    "gui": (SANS_SESSION, "argus-df gui"),
    "user add": ("user.create", 'argus-df user add tech1 --nom "A. Diop" --niveau 2'),
    "user list": ("user.list", "argus-df user list"),
    "user disable": ("user.disable", "argus-df user disable tech1"),
    "habilitation grant": ("habilitation.grant", 'argus-df habilitation grant expert1 acquisition --certificat "ISO 27037 / attest. 2026-14" --jusqu-au 2027-06-30'),
    "habilitation revoke": ("habilitation.revoke", "argus-df habilitation revoke expert1 acquisition"),
    "habilitation list": ("habilitation.list", "argus-df habilitation list expert1"),
    "case create": ("case.create", 'argus-df case create CASE-2026-001 --titre "Clé USB saisie" --reference "Réquisition 12/2026"'),
    "case list": (SESSION, "argus-df case list"),
    "case show": ("case.show", "argus-df case show CASE-2026-001"),
    "case assign": ("case.assign", "argus-df case assign CASE-2026-001 tech1 --jusqu-au 2027-06-30"),
    "case revoke": ("case.revoke", "argus-df case revoke CASE-2026-001 tech1"),
    "case close": ("case.close.request", "argus-df case close CASE-2026-001"),
    "case approve": ("case.close.approve", "argus-df case approve 1"),
    "evidence add": ("evidence.add", "argus-df evidence add CASE-2026-001 ~/images/cle.E01 --scelle S-1"),
    "evidence list": ("evidence.list", "argus-df evidence list CASE-2026-001"),
    "evidence verify": ("evidence.verify", "argus-df evidence verify CASE-2026-001 E-01"),
    "evidence analyze": ("evidence.analyze", "argus-df evidence analyze CASE-2026-001 E-01"),
    "evidence partitions": ("evidence.browse", "argus-df evidence partitions CASE-2026-001 E-01"),
    "evidence files": ("evidence.browse", "argus-df evidence files CASE-2026-001 E-01 --supprimes --type pdf"),
    "evidence file": ("evidence.browse", "argus-df evidence file CASE-2026-001 E-01 42"),
    "evidence extract": ("evidence.extract", "argus-df evidence extract CASE-2026-001 E-01 42 --vers ~/extraits"),
    "evidence search": ("evidence.search", "argus-df evidence search CASE-2026-001 E-01 --mot-cle facture"),
    "evidence export": ("evidence.export", "argus-df evidence export CASE-2026-001 E-01 --vers analyse.json"),
    "evidence recover": ("evidence.recover", "argus-df evidence recover CASE-2026-001 E-01"),
    "evidence deleted": ("evidence.browse", "argus-df evidence deleted CASE-2026-001 E-01 --etat intact"),
    "evidence carved": ("evidence.browse", "argus-df evidence carved CASE-2026-001 E-01 --etat recupere"),
    "evidence extract-carved": ("evidence.extract", "argus-df evidence extract-carved CASE-2026-001 E-01 7 --vers ~/extraits"),
    "evidence recycle-bin": ("evidence.browse", "argus-df evidence recycle-bin CASE-2026-001 E-01"),
    "acquisition request": ("acquisition.request", "argus-df acquisition request CASE-2026-001 /dev/sdb --format ewf --scelle S-1 --bloqueur Tableau-T8"),
    "acquisition run": ("acquisition.run", "argus-df acquisition run 1"),
    "acquisition list": ("acquisition.view", "argus-df acquisition list CASE-2026-001"),
    "acquisition show": ("acquisition.view", "argus-df acquisition show CASE-2026-001"),
    "artefacts extract": ("artefacts.extract", "argus-df artefacts extract CASE-2026-001 E-01"),
    "artefacts registre": ("artefacts.view", "argus-df artefacts registre CASE-2026-001 E-01 --famille usb"),
    "artefacts navigateurs": ("artefacts.view", "argus-df artefacts navigateurs CASE-2026-001 E-01 --type telechargement"),
    "artefacts export": ("artefacts.export", "argus-df artefacts export CASE-2026-001 E-01 --vers artefacts.json"),
    "timeline build": ("timeline.build", "argus-df timeline build CASE-2026-001 --tz Africa/Dakar"),
    "timeline show": ("timeline.view", "argus-df timeline show CASE-2026-001 --depuis 2026-11-01 --jusqua 2026-11-30 --type suppression"),
    "timeline export": ("timeline.export", "argus-df timeline export CASE-2026-001 --vers chronologie.csv --supprimes"),
    "report generate": ("report.generate", "argus-df report generate CASE-2026-001 --vers ~/rapports"),
    "report list": ("report.list", "argus-df report list CASE-2026-001"),
    "report verify": ("report.verify", "argus-df report verify ~/rapports/CASE-2026-001-R001.pdf"),
    "audit verify": ("audit.verify", "argus-df audit verify"),
    "audit seal": ("audit.seal", "argus-df audit seal --export sceau.json"),
    "audit log": ("audit.log", "argus-df audit log --dossier CASE-2026-001 --limite 20"),
    "exercice ouvrir": ("exercise.open", "argus-df exercice ouvrir paquet/ --modele reponses.json"),
    "exercice soumettre": ("exercise.submit", "argus-df exercice soumettre paquet/ reponses.json"),
    "exercice corriger": ("exercise.grade", "argus-df exercice corriger paquet/ --vers correction.json"),
    "examen commencer": ("exam.start", "argus-df examen commencer sujet/"),
    "examen etat": ("exam.status", "argus-df examen etat sujet/"),
    "examen terminer": ("exam.finish", "argus-df examen terminer sujet/ constatations.json --vers rendu/ --rapport rapport.pdf"),
    "examen verifier": ("exam.verify", "argus-df examen verifier rendu/ sujet/ --code-debut CODE1 --code-fin CODE2"),
    "examen corriger": ("exam.grade", "argus-df examen corriger rendu/ sujet/ --notes notes.json --vers corrections/C-001.json"),
    "examen grille": ("exam.sheet", "argus-df examen grille rendu/ sujet/ --vers notes.json"),
    "examen promotion": ("exam.cohort", "argus-df examen promotion corrections/ --csv promotion.csv"),
}

# Nom lisible des arguments : (dans la syntaxe, explication quand la CLI n'en donne pas).
ARGUMENTS = {
    "username": ("identifiant", "Identifiant du compte."),
    "domaine": ("domaine", "Domaine d'actes sensibles, ex. acquisition."),
    "number": ("dossier", "Numéro du dossier, ex. CASE-2026-001."),
    "approval_id": ("demande", "Numéro de la demande, donné par « case show »."),
    "path": ("image", "Image disque RAW ou E01 (premier segment)."),
    "source": ("source", "Support à acquérir : périphérique (/dev/sdb) ou fichier image source."),
    "label": ("preuve", "Preuve du dossier, ex. E-01."),
    "file_id": ("fichier", "Numéro de l'entrée, donné par « evidence files »."),
    "carved_id": ("objet", "Numéro de l'objet, donné par « evidence carved »."),
    "fichier": ("rapport", "Rapport PDF à vérifier."),
}
AIDES = {"--limite": "Nombre d'entrées affichées."}  # options sans aide dans la CLI


@dataclass(frozen=True)
class Commande:
    nom: str
    aide: str
    params: list
    niveau: str
    exemple: str


def commandes() -> list[Commande]:
    """Toutes les commandes visibles de la CLI, dans l'ordre des groupes."""
    trouvees: dict[str, object] = {}

    def parcourir(groupe, prefixe=""):
        for nom, c in groupe.commands.items():
            if getattr(c, "hidden", False):
                continue
            if hasattr(c, "commands"):
                parcourir(c, f"{prefixe}{nom} ")
            else:
                trouvees[f"{prefixe}{nom}"] = c

    parcourir(typer.main.get_command(app))
    if ecart := set(trouvees) ^ set(COMMANDES):
        raise SystemExit(f"Commandes à décrire dans COMMANDES, ou disparues de la CLI : {', '.join(sorted(ecart))}")
    return [
        Commande(n, trouvees[n].help or "", [p for p in trouvees[n].params if p.name != "help"], niveau(a), ex)
        for n, (a, ex) in COMMANDES.items()
    ]


def niveau(action: str) -> str:
    if action in (SANS_SESSION, SESSION):
        return action
    if action in ADMIN_ACTIONS:
        return LEVEL_LABELS[Level.ADMIN]
    minimum = CASE_ACTIONS.get(action, GLOBAL_ACTIONS.get(action))
    if minimum is None:
        raise SystemExit(f"Action inconnue de argus.core.authz : {action}")
    if action in GLOBAL_ACTIONS and minimum == Level.OPERATEUR:
        return "Tout compte"
    return LEVEL_LABELS[Level(minimum)]


def nom_argument(p) -> str:
    return ARGUMENTS.get(p.name, (p.name, ""))[0]


def syntaxe(c: Commande) -> str:
    morceaux = [f"argus-df {c.nom}"]
    for p in c.params:
        if p.param_type_name == "argument":
            n = f"<{nom_argument(p)}>"
            morceaux.append(n if p.required else f"[{n}]")
    morceaux += [f"{p.opts[0]} <…>" for p in c.params if p.param_type_name == "option" and p.required]
    if any(p.param_type_name == "option" and not p.required for p in c.params):
        morceaux.append("[options]")
    return " ".join(morceaux)


def lignes(c: Commande) -> list[tuple[str, str]]:
    out = []
    for p in c.params:
        if p.param_type_name == "argument":
            aide = getattr(p, "help", None) or ARGUMENTS.get(p.name, ("", ""))[1]
            out.append((f"<{nom_argument(p)}>", aide + ("" if p.required else " Facultatif.")))
            continue
        aide = getattr(p, "help", None) or AIDES.get(p.opts[0], "")
        if p.required:
            aide = f"{aide} Obligatoire."
        elif not p.is_flag and p.default not in (None, "") and "défaut" not in aide:
            aide = f"{aide} Par défaut : {'le dossier courant' if str(p.default) == '.' else p.default}."
        out.append((p.opts[0], aide.strip()))
    return out


def styles() -> dict[str, ParagraphStyle]:
    _register()
    base = ParagraphStyle("base", fontName=BODY, fontSize=8.5, leading=12, textColor=INK)
    mono = ParagraphStyle("mono", parent=base, fontName="Courier", fontSize=8.5, leading=11)
    return {
        "base": base,
        "mono": mono,
        "titre": ParagraphStyle("titre", parent=base, fontName=BOLD, fontSize=24, leading=30, textColor=ACCENT),
        "sous": ParagraphStyle("sous", parent=base, fontSize=10.5, leading=15, textColor=MUTED),
        "h1": ParagraphStyle("h1", parent=base, fontName=BOLD, fontSize=14, leading=18, spaceBefore=6, spaceAfter=2, textColor=ACCENT),
        "muted": ParagraphStyle("muted", parent=base, fontSize=8, leading=11, textColor=MUTED),
        "commande": ParagraphStyle("commande", parent=mono, fontName="Courier-Bold", fontSize=10.5, leading=13),
        "droite": ParagraphStyle("droite", parent=base, fontSize=7.5, leading=13, alignment=2, textColor=MUTED),
        "petit": ParagraphStyle("petit", parent=base, fontSize=7.8, leading=10.4),
        "index": ParagraphStyle("index", parent=mono, fontName="Courier-Bold", fontSize=7.8, leading=9.6),
        "index2": ParagraphStyle("index2", parent=base, fontSize=7.4, leading=9.6),
        "option": ParagraphStyle("option", parent=mono, fontSize=8, leading=10.4),
    }


def bloc_code(texte: list[str], st) -> Table:
    t = Table([[Paragraph("<br/>".join(safe(x) for x in texte), st["mono"])]], colWidths=[LARGEUR])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), BAND), ("LEFTPADDING", (0, 0), (-1, -1), 7), ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))  # fmt: skip
    return t


def grille(rows, largeurs, st, styles_colonnes) -> Table:
    t = Table([[Paragraph(safe(v), st[s]) for v, s in zip(r, styles_colonnes, strict=True)] for r in rows], colWidths=largeurs)
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -2), 0.25, RULE), ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4), ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
    ]))  # fmt: skip
    return t


def ancre(nom: str) -> str:
    return "cmd-" + nom.replace(" ", "-")


def fiche(c: Commande, st) -> KeepTogether:
    titre = Paragraph(f'<a name="{ancre(c.nom)}"/>{safe(c.nom)}', st["commande"])
    tete = Table([[titre, Paragraph(safe(c.niveau), st["droite"])]], colWidths=[LARGEUR * 0.62, LARGEUR * 0.38])
    tete.setStyle(TableStyle([
        ("LINEABOVE", (0, 0), (-1, 0), 0.8, ACCENT), ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
    ]))  # fmt: skip
    tete.signet = (1, c.nom, ancre(c.nom))
    corps = [tete, Paragraph(safe(c.aide), st["base"]), Spacer(1, 4)]
    if ls := lignes(c):
        corps += [Paragraph(safe(syntaxe(c)), st["mono"]), Spacer(1, 2)]
        corps += [grille(ls, [38 * mm, LARGEUR - 38 * mm], st, ["option", "petit"]), Spacer(1, 4)]
    return KeepTogether([*corps, bloc_code([f"$ {c.exemple}"], st), Spacer(1, 8)])


ENQUETE = [
    ("1. Préparer (administrateur)", ["user add ope1", "user add tech1", "user add expert1", "case create", "case assign"]),
    ("2. Enregistrer la preuve (L1)", ["evidence add", "evidence verify"]),
    ("3. Analyser et récupérer (L2)", ["evidence analyze", "evidence files", "evidence recover", "evidence extract"]),
    ("4. Extraire les artefacts (L2)", ["artefacts extract", "artefacts registre", "artefacts navigateurs"]),
    ("5. Reconstituer les faits (L2)", ["timeline build", "timeline show"]),
    ("6. Conclure (L3)", ["report generate", "report verify", "audit seal", "case close"]),
]


def premiere_page(cs: list[Commande], st) -> list:
    return [
        Paragraph("ARGUS DF", st["titre"]),
        Paragraph("100 Eyes. One Truth.", st["sous"]),
        Spacer(1, 8),
        Paragraph(f"<b>Les {len(cs)} commandes</b>, version {safe(__version__)}. Environnement de base : Kali Linux.", st["base"]),
        Spacer(1, 12),
        Paragraph("Installer sur Kali", st["h1"]),
        Paragraph("Ouvrir un nouveau terminal après l'installation, pour que la commande soit trouvée.", st["base"]),
        Spacer(1, 3),
        bloc_code(["$ sudo apt install pipx", "$ pipx ensurepath", "$ pipx install argus-df", '$ argus-df init --admin admin --nom "Administrateur"', "$ argus-df login admin"], st),
        Spacer(1, 12),
        Paragraph("Une enquête, dans l'ordre", st["h1"]),
        grille([(e, " · ".join(x.replace(" ", "\u00a0") for x in c)) for e, c in ENQUETE], [62 * mm, LARGEUR - 62 * mm], st, ["petit", "option"]),
        Spacer(1, 12),
        Paragraph("Niveaux", st["h1"]),
        grille(
            [
                ("L1 Opérateur", "Enregistre les preuves et vérifie leurs empreintes."),
                ("L2 Technicien forensic", "Analyse, récupère, extrait, construit la chronologie."),
                ("L3 Expert forensic", "Signe les rapports et le journal, demande et approuve la clôture."),
                ("L4 Administrateur", "Gère les comptes et les affectations. N'accède jamais au contenu des preuves."),
            ],
            [44 * mm, LARGEUR - 44 * mm], st, ["petit", "petit"],
        ),
        Spacer(1, 5),
        Paragraph("Chaque fiche indique le niveau minimal. Un niveau supérieur (L2, L3) peut aussi exécuter la commande, à condition "
                  "d'être affecté au dossier.", st["muted"]),
        Spacer(1, 12),
        Paragraph("Options communes", st["h1"]),
        grille(
            [
                ("--help", "Aide de n'importe quelle commande : argus-df evidence add --help."),
                ("--version", "Version installée : argus-df --version."),
                ("--home", "Autre espace de travail, avant la commande : argus-df --home /cas/espace case list. Ou la variable ARGUS_HOME."),
                ("--json", "Sortie JSON, pour les scripts, sur les commandes qui la proposent."),
            ],
            [30 * mm, LARGEUR - 30 * mm], st, ["option", "petit"],
        ),
        Spacer(1, 12),
        Paragraph("N'analysez que des supports que vous avez le droit d'examiner : réquisition, ordonnance, mandat ou accord écrit du "
                  "propriétaire. Indiquez cette référence à la création du dossier (case create --reference).", st["base"]),
        PageBreak(),
    ]  # fmt: skip


def en_un_coup_d_oeil(cs: list[Commande], st) -> list:
    """Toutes les commandes sur une page ; chaque nom mène à sa fiche."""
    rows = [
        [Paragraph(f'<a href="#{ancre(c.nom)}" color="{ACCENT.hexval().replace("0x", "#")}">{safe(c.nom)}</a>', st["index"]),
         Paragraph(safe(c.aide), st["index2"])]
        for c in cs
    ]  # fmt: skip
    t = Table(rows, colWidths=[42 * mm, LARGEUR - 42 * mm])
    groupes = [c.nom.split(" ")[0] if " " in c.nom else "" for c in cs]
    traits = [("LINEABOVE", (0, i), (-1, i), 0.5, RULE) for i in range(1, len(cs)) if groupes[i] != groupes[i - 1]]
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 1.6), ("BOTTOMPADDING", (0, 0), (-1, -1), 1.6), *traits,
    ]))  # fmt: skip
    titre = Paragraph('<a name="index"/>Toutes les commandes en un coup d\'œil', st["h1"])
    titre.signet = (0, "Toutes les commandes", "index")
    intro = Paragraph("À faire précéder de « argus-df ». Cliquez sur une commande pour ouvrir sa fiche.", st["muted"])
    return [titre, intro, Spacer(1, 5), t, PageBreak()]


class Document(SimpleDocTemplate):
    """Ajoute les signets du PDF (volet de navigation)."""

    def afterFlowable(self, flowable):  # nom imposé par ReportLab
        if signet := getattr(flowable, "signet", None):
            self.canv.addOutlineEntry(signet[1], signet[2], signet[0], closed=signet[0] == 0)


def generer(sortie: Path) -> int:
    st, cs = styles(), commandes()
    histoire = premiere_page(cs, st) + en_un_coup_d_oeil(cs, st)
    for cle, titre, intro in GROUPES:
        du_groupe = [c for c in cs if (c.nom.split(" ")[0] if " " in c.nom else "") == cle]
        fiches = [fiche(c, st) for c in du_groupe]
        h1 = Paragraph(f'<a name="groupe-{cle or "base"}"/>{titre}', st["h1"])
        h1.signet = (0, titre, f"groupe-{cle or 'base'}")
        entete = [h1, Paragraph(safe(intro), st["muted"]), Spacer(1, 7)]
        histoire += [CondPageBreak(75 * mm), *entete, *fiches, Spacer(1, 4)]
    toile = type("Toile", (_NumberedCanvas,), {"footer_text": f"ARGUS DF {__version__} · Les commandes"})
    # ReportLab ajoute 6 points de marge intérieure : retirés ici, pour aligner textes et tableaux.
    doc = Document(
        str(sortie), pagesize=A4, leftMargin=18 * mm - 6, rightMargin=18 * mm - 6, topMargin=16 * mm, bottomMargin=19 * mm,
        title=f"ARGUS DF {__version__} : les commandes", author="Projet ARGUS DF", subject="Référence de la ligne de commande", lang="fr", invariant=1,
    )  # fmt: skip
    doc.build(histoire, canvasmaker=toile)
    return len(cs)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    destination = Path(sys.argv[1] if len(sys.argv) > 1 else "docs/ARGUS-DF-commandes.pdf")
    print(f"{generer(destination)} commandes écrites dans {destination}")
