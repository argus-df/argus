"""Métadonnées EXIF des images (Pillow), sans décoder les pixels."""

from __future__ import annotations

import io
import struct
from typing import Any

from PIL import Image, UnidentifiedImageError

EXIF_TYPES = {"jpeg", "tiff", "png", "webp"}
MAX_IMAGE_BYTES = 64 * 1024 * 1024

TAGS = {
    0x010F: "make",
    0x0110: "model",
    0x0131: "software",
    0x0132: "datetime",
    0x013B: "artist",
}
EXIF_IFD_TAGS = {0x9003: "datetime_original", 0x9004: "datetime_digitized", 0xA431: "body_serial_number"}


def _clean(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip("\x00")
    if isinstance(value, str):
        return value.rstrip("\x00").strip()
    return value


def _dms_to_decimal(dms, ref: str) -> float | None:
    try:
        deg, minutes, seconds = (float(x) for x in dms)
    except (TypeError, ValueError, ZeroDivisionError):
        return None
    value = deg + minutes / 60 + seconds / 3600
    return round(-value if ref in ("S", "W") else value, 6)


def read_exif(data: bytes) -> dict[str, Any] | None:
    """Champs EXIF utiles à l'enquête, ou None si l'image n'en contient pas."""
    try:
        with Image.open(io.BytesIO(data)) as img:
            exif = img.getexif()
            result = {key: _clean(exif[tag]) for tag, key in TAGS.items() if tag in exif}
            sub = exif.get_ifd(0x8769)
            result.update({key: _clean(sub[tag]) for tag, key in EXIF_IFD_TAGS.items() if tag in sub})
            gps = exif.get_ifd(0x8825)
            if 2 in gps and 4 in gps:
                lat = _dms_to_decimal(gps[2], _clean(gps.get(1, "N")))
                lon = _dms_to_decimal(gps[4], _clean(gps.get(3, "E")))
                if lat is not None and lon is not None:
                    result["gps_latitude"], result["gps_longitude"] = lat, lon
            if result:
                result["dimensions"] = f"{img.width}x{img.height}"
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError, struct.error):
        return None
    return result or None

