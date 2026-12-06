"""État des fichiers supprimés dont les métadonnées subsistent (EF-30, EF-32).

Pour chaque entrée supprimée, ARGUS confronte ce que les métadonnées décrivent
(adresses des blocs, taille) à l'allocation actuelle des blocs, puis contrôle
le contenu relu :

    intact              aucun bloc repris par un autre fichier, contenu relu
                        en entier, et structure du format valide quand elle
                        est contrôlable ;
    partiel             une partie des blocs a été reprise, ou le contenu relu
                        est incomplet, nul, ou de structure invalide ;
    metadonnees_seules  il ne reste que le nom ou l'entrée de métadonnées : pas
                        d'adresse de bloc, entrée réattribuée, ou tous les blocs
                        repris.

La confiance dans un état « intact » dépend de ce qui a pu être vérifié :
    elevee   sommes de contrôle du format concordantes (PNG, ZIP, Office récent) ;
    moyenne  structure complète et cohérente, sans somme de contrôle (JPEG, PDF, OLE2) ;
    faible   format sans structure contrôlable (texte, inconnu) : seule
             l'allocation des blocs renseigne. Un bloc libre a pu être réécrit
             puis libéré de nouveau sans que rien ne le montre.

Sur FAT et exFAT, la chaîne de clusters d'un fichier supprimé est effacée.
The Sleuth Kit suppose alors des clusters consécutifs à partir du premier et
saute ceux qui sont alloués : un contenu reconstitué sur des clusters non
consécutifs est donc une hypothèse, classée « partiel ».
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

import pytsk3

from argus.forensics import formats, signatures, tree
from argus.forensics.allocation import AllocationMap

INTACT, PARTIEL, METADONNEES = "intact", "partiel", "metadonnees_seules"
ELEVEE, MOYENNE, FAIBLE = "elevee", "moyenne", "faible"
CONFIDENCE = {formats.VERIFIE: ELEVEE, formats.COHERENT: MOYENNE, formats.NON_VERIFIABLE: FAIBLE}
METHOD = "métadonnées du système de fichiers (The Sleuth Kit)"
MAX_CHECK_BYTES = 256 * 1024 * 1024

FAT_FAMILY = {int(pytsk3.TSK_FS_TYPE_FAT12), int(pytsk3.TSK_FS_TYPE_FAT16), int(pytsk3.TSK_FS_TYPE_FAT32),
              int(pytsk3.TSK_FS_TYPE_EXFAT)}  # fmt: skip
CONTENT_ATTRS = {int(pytsk3.TSK_FS_ATTR_TYPE_DEFAULT), int(pytsk3.TSK_FS_ATTR_TYPE_NTFS_DATA)}
ATTR_RES = int(pytsk3.TSK_FS_ATTR_RES)
RUN_SKIP = int(pytsk3.TSK_FS_ATTR_RUN_FLAG_SPARSE) | int(pytsk3.TSK_FS_ATTR_RUN_FLAG_FILLER)


@dataclass(frozen=True)
class DeletedState:
    state: str
    confidence: str | None  # seulement pour « intact »
    reason: str
    resident: bool
    blocks_described: int  # blocs décrits par les métadonnées
    blocks_reallocated: int  # parmi eux, blocs aujourd'hui alloués à un autre fichier
    first_block: int | None
    restored_size: int
    sha256: str | None  # empreinte du contenu relu, si l'état est « intact » ou « partiel »
    real_type: str | None
    check_status: str | None
    check_detail: str | None


def is_candidate(node: tree.Node) -> bool:
    """Entrée supprimée qui désigne (ou désignait) le contenu d'un fichier."""
    return node.deleted and (node.type_letters.startswith("r/") or node.type_letters.endswith("/r"))


def _content_attr(node: tree.Node):
    for attr in node.file:
        a_type, a_id = int(attr.info.type), int(attr.info.id)
        if node.attr_type is not None:
            if (a_type, a_id) == (node.attr_type, node.attr_id):
                return attr
        elif a_type in CONTENT_ATTRS:
            return attr
    return None


def _runs(attr) -> list[tuple[int, int]]:
    out = []
    for run in attr:
        if int(run.flags) & RUN_SKIP or int(run.len) == 0:
            continue
        out.append((int(run.addr), int(run.len)))
    return out


def _only(state: str, reason: str, **extra) -> DeletedState:
    values = dict(confidence=None, resident=False, blocks_described=0, blocks_reallocated=0, first_block=None,
                  restored_size=0, sha256=None, real_type=None, check_status=None, check_detail=None)  # fmt: skip
    values.update(extra)
    return DeletedState(state, reason=reason, **values)


def assess(node: tree.Node, amap: AllocationMap, ftype: int) -> DeletedState:
    if node.meta_type is None:
        return _only(METADONNEES, "Seul le nom subsiste : l'entrée de métadonnées est introuvable.")
    if node.realloc:
        return _only(METADONNEES, "L'entrée de métadonnées a été réattribuée à un autre fichier : "
                                  "le contenu qu'elle désigne n'est plus celui du fichier supprimé.")  # fmt: skip
    if node.size == 0:
        return _only(METADONNEES, "Taille nulle dans les métadonnées : aucun contenu à relire.")
    try:
        attr = _content_attr(node)
        runs = _runs(attr) if attr is not None else []
    except OSError as exc:
        return _only(METADONNEES, f"The Sleuth Kit ne reconstitue pas les blocs du fichier : {exc}")
    resident = attr is not None and bool(int(attr.info.flags) & ATTR_RES)
    if attr is None or (not resident and not runs):
        return _only(METADONNEES, "Les métadonnées ne désignent plus aucun bloc (adresses effacées à la suppression).")

    bs = amap.block_size
    described = sum(length for _, length in runs)
    reallocated = sum(amap.allocated_count(addr, length) for addr, length in runs)
    first_block = runs[0][0] if runs else None
    common = dict(resident=resident, blocks_described=described, blocks_reallocated=reallocated, first_block=first_block,
                  check_status=None, check_detail=None)  # fmt: skip
    if not resident and reallocated == described:
        if ftype in FAT_FAMILY:
            reason = ("Le premier cluster du fichier est alloué aujourd'hui à un autre fichier : la chaîne de "
                      "clusters étant effacée, le contenu ne peut pas être reconstitué.")  # fmt: skip
        else:
            reason = f"Les {described} bloc(s) désignés sont tous alloués aujourd'hui à d'autres fichiers."
        return _only(METADONNEES, reason, **common)

    # Contenu tel que TSK le restitue
    h, parts, restored = hashlib.sha256(), [], 0
    try:
        for chunk in node.iter_content(strict=False):
            h.update(chunk)
            restored += len(chunk)
            if restored <= MAX_CHECK_BYTES:
                parts.append(chunk)
    except OSError as exc:
        return _only(PARTIEL, f"Lecture interrompue : {exc}", restored_size=restored, **common)
    content = b"".join(parts)
    kind = signatures.identify(content[:65536])
    common.update(restored_size=restored, sha256=h.hexdigest(), real_type=kind)

    problems = []
    if reallocated:
        problems.append(f"{reallocated} bloc(s) sur {described} repris par d'autres fichiers")
    if not resident and described * bs < node.size:
        problems.append(f"les métadonnées ne décrivent que {described * bs} octets sur {node.size}")
    if ftype in FAT_FAMILY and len(runs) > 1:
        problems.append("clusters non consécutifs : TSK a sauté des clusters alloués, contenu reconstitué par hypothèse")
    if restored < node.size:
        problems.append(f"{restored} octets relus sur {node.size}")
    if content and content.count(0) == len(content):
        problems.append("contenu entièrement nul (blocs effacés)")
    # Une extension qui annonce un format absent n'est pas une preuve de réécriture (le fichier peut
    # avoir été mal nommé exprès) : c'est une alerte, qui limite la confiance, pas un déclassement.
    ext = signatures.extension_of(node.stream or node.name)
    alert = None
    if kind in ("texte", "inconnu") and ext in signatures.STRONG_EXTENSIONS:
        alert = (f"Alerte : extension .{ext} sans la signature {signatures.STRONG_EXTENSIONS[ext]} attendue "
                 "(extension trompeuse, ou contenu remplacé : impossible de trancher).")  # fmt: skip

    check = formats.check(kind, content) if restored <= MAX_CHECK_BYTES else None
    if check is not None:
        common.update(check_status=check.status, check_detail=check.detail)
        if check.status in (formats.INVALIDE, formats.TRONQUE):
            problems.append(f"structure {kind} invalide : {check.detail}")
    if problems:
        return _only(PARTIEL, "Contenu non intact : " + " ; ".join(problems) + ".", **common)

    status = check.status if check is not None else formats.NON_VERIFIABLE
    where = "dans l'entrée de métadonnées (contenu résident)" if resident else f"sur {described} bloc(s) tous libres"
    reason = f"Contenu relu en entier {where}. {check.detail if check else 'Contrôle de structure non effectué (fichier trop grand).'}"
    confidence = CONFIDENCE.get(status, FAIBLE)
    if alert:
        reason, confidence = f"{reason} {alert}", FAIBLE
    return DeletedState(INTACT, confidence=confidence, reason=reason, **common)
