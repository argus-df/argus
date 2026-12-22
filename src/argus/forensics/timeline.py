"""Chronologie : fuseaux, regroupement des horodatages en événements, formats de date.

Règles (EF-40) :

- tout instant est conservé en UTC, en nanosecondes depuis 1970 ;
- l'affichage se fait dans un fuseau déclaré (base IANA, par exemple
  « Africa/Dakar »), heure d'été comprise ;
- FAT et exFAT enregistrent l'heure locale de l'appareil, sans fuseau : elle
  est convertie en UTC avec le fuseau de l'appareil, déclaré par l'enquêteur,
  et l'événement garde la trace de cette conversion ;
- comme `mactime`, les horodatages égaux d'une même entrée forment un seul
  événement, noté « macb » (m : modification du contenu, a : accès,
  c : changement des métadonnées, b : création). ARGUS les compare à la
  nanoseconde ; `mactime`, qui lit le format body, à la seconde.
"""

from __future__ import annotations

import re
from datetime import UTC, date, datetime, time, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from argus.core.errors import ValidationError

NS = 1_000_000_000
EPOCH = datetime(1970, 1, 1)
MACB = "macb"
KINDS = {"m": "modification", "a": "acces", "c": "changement", "b": "creation"}
DELETION = "suppression"  # mise à la corbeille Windows (fichier $I)
TYPES = (*KINDS, DELETION)

SOURCE_SI = "SI"  # NTFS, attribut $STANDARD_INFORMATION
SOURCE_FN = "FN"  # NTFS, attribut $FILE_NAME
SOURCE_FS = "FS"  # autres systèmes de fichiers
SOURCE_RECYCLE = "CORBEILLE"
SOURCE_REGISTRE = "REGISTRE"  # artefact du registre Windows (phase 6)
SOURCE_NAVIGATEUR = "NAVIGATEUR"  # artefact de navigateur (phase 6)
SOURCES = (SOURCE_SI, SOURCE_FN, SOURCE_FS, SOURCE_RECYCLE, SOURCE_REGISTRE, SOURCE_NAVIGATEUR)
SOURCE_LABELS = {
    SOURCE_SI: "NTFS $STANDARD_INFORMATION",
    SOURCE_FN: "NTFS $FILE_NAME",
    SOURCE_FS: "système de fichiers",
    SOURCE_RECYCLE: "corbeille Windows ($I)",
    SOURCE_REGISTRE: "registre Windows",
    SOURCE_NAVIGATEUR: "navigateur",
}


def zone(name: str) -> ZoneInfo:
    """Fuseau IANA ; « UTC » est accepté partout."""
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValidationError(f"Fuseau inconnu : {name!r}. Exemples : Africa/Dakar, Europe/Paris, UTC.") from None


def local_to_utc_ns(stored_ns: int, source: ZoneInfo) -> int:
    """Heure locale de l'appareil (conservée comme si elle était UTC) → instant UTC.

    Une heure qui n'existe pas (passage à l'heure d'été) ou qui existe deux fois
    (retour à l'heure d'hiver) est lue avec le décalage d'avant le changement
    (`fold=0`) : l'appareil n'a pas enregistré lequel des deux il appliquait.
    """
    if stored_ns == 0:
        return 0
    seconds, nanos = divmod(stored_ns, NS)
    wall = (EPOCH + timedelta(seconds=seconds)).replace(tzinfo=source)
    return int(wall.astimezone(UTC).timestamp()) * NS + nanos


def group(times: dict[str, int]) -> list[tuple[int, str]]:
    """Regroupe les horodatages égaux : {"m": t1, "a": t2, ...} → [(instant, "m.c."), ...], instants nuls exclus."""
    out = []
    for value in sorted({v for v in times.values() if v}):
        out.append((value, "".join(k if times.get(k) == value else "." for k in MACB)))
    return out


def _parts(ns: int) -> tuple[int, int]:
    return divmod(ns, NS)


def format_utc(ns: int) -> str:
    seconds, nanos = _parts(ns)
    base = (EPOCH + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{base}.{nanos:09d}Z" if nanos else f"{base}Z"


def format_local(ns: int, tz: ZoneInfo) -> str:
    """ISO 8601 avec le décalage du fuseau à cet instant (« 2026-11-30T11:00:00+01:00 »)."""
    seconds, nanos = _parts(ns)
    moment = datetime.fromtimestamp(0, UTC) + timedelta(seconds=seconds)
    local = moment.astimezone(tz)
    base = local.strftime("%Y-%m-%dT%H:%M:%S")
    offset = local.strftime("%z")
    offset = "+00:00" if not offset else f"{offset[:3]}:{offset[3:]}"
    return f"{base}.{nanos:09d}{offset}" if nanos else f"{base}{offset}"


MOMENT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d{1,9})?)?)?(Z|[+-]\d{2}:\d{2})?$")


def parse_moment(text: str, tz: ZoneInfo, end: bool = False) -> int:
    """Date ou date-heure saisie par l'enquêteur → instant UTC (ns).

    Sans décalage explicite, la saisie est lue dans le fuseau d'affichage. Une
    date seule désigne la journée entière : début de journée pour `--depuis`,
    fin de journée (incluse) pour `--jusqua`.
    """
    value = text.strip()
    if not MOMENT_RE.match(value):
        raise ValidationError(f"Date attendue au format AAAA-MM-JJ ou AAAA-MM-JJTHH:MM[:SS] : {text!r}")
    try:
        if len(value) == 10:
            day = date.fromisoformat(value)
            moment = datetime.combine(day + timedelta(days=1) if end else day, time(), tzinfo=tz)
            ns = _to_ns(moment)
            return ns - 1 if end else ns
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValidationError(f"Date invalide : {text!r}") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=tz)
    nanos = 0
    frac = re.search(r"\.(\d{1,9})", value)
    if frac:
        nanos = int(frac.group(1).ljust(9, "0"))
        parsed = parsed.replace(microsecond=0)
    ns = _to_ns(parsed) + nanos
    if end and not frac:
        # « jusqu'à 10:00 » inclut toute la seconde (ou la minute) indiquée.
        ns += (NS if value.count(":") >= 2 else 60 * NS) - 1
    return ns


def _to_ns(moment: datetime) -> int:
    delta = moment.astimezone(UTC) - datetime(1970, 1, 1, tzinfo=UTC)
    return (delta.days * 86_400 + delta.seconds) * NS + delta.microseconds * 1000


def glob_to_like(pattern: str) -> str:
    """Motif de chemin (« * » et « ? ») → motif SQL LIKE ; sans joker, recherche la chaîne n'importe où."""
    escaped = pattern.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    if "*" not in pattern and "?" not in pattern:
        return f"%{escaped}%"
    return escaped.replace("*", "%").replace("?", "_")
