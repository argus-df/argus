"""Horodatages des artefacts, ramenés à la base commune d'ARGUS :
nanosecondes UTC depuis 1970 (comme la chronologie, voir forensics.timeline).

Trois origines se présentent :
- FILETIME : unités de 100 ns depuis le 1601-01-01 (registre Windows, UserAssist, SAM) ;
- temps WebKit : microsecondes depuis le 1601-01-01 (Chrome, Edge) ;
- temps Unix en microsecondes depuis le 1970-01-01 (Firefox).

Une valeur nulle (0 ou None) ne désigne pas un instant : on rend None.
"""

from __future__ import annotations

FILETIME_EPOCH = 11_644_473_600  # secondes entre 1601-01-01 et 1970-01-01 (UTC)


def filetime_to_ns(ticks: int | None) -> int | None:
    """FILETIME (100 ns depuis 1601) -> ns depuis 1970."""
    if not ticks:
        return None
    return ticks * 100 - FILETIME_EPOCH * 1_000_000_000


def webkit_to_ns(micros: int | None) -> int | None:
    """Temps WebKit/Chrome (µs depuis 1601) -> ns depuis 1970."""
    if not micros:
        return None
    return micros * 1000 - FILETIME_EPOCH * 1_000_000_000


def unix_micros_to_ns(micros: int | None) -> int | None:
    """Microsecondes depuis 1970 (Firefox) -> ns depuis 1970."""
    if not micros:
        return None
    return micros * 1000
