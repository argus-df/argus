"""Horodatage : toujours en UTC, au format ISO 8601 triable lexicographiquement."""

from __future__ import annotations

from datetime import UTC, date, datetime, time, timedelta

FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def now() -> datetime:
    return datetime.now(UTC)


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime(FORMAT)


def now_iso() -> str:
    return iso(now())


def in_hours(hours: float) -> str:
    return iso(now() + timedelta(hours=hours))


def end_of_day_iso(day: date) -> str:
    """Fin de journée UTC : une habilitation « jusqu'au 31/12 » couvre tout le 31."""
    return iso(datetime.combine(day, time(23, 59, 59, 999999), tzinfo=UTC))


def iso_ns(value: int) -> str | None:
    """Horodatage d'un système de fichiers (nanosecondes depuis 1970) en ISO 8601 UTC ; 0 : absent."""
    if not value:
        return None
    seconds, nanos = divmod(value, 1_000_000_000)
    try:
        base = datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%dT%H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return f"hors plage ({value} ns)"
    return f"{base}.{nanos:09d}Z"
