"""Phase 4 : moteur de chronologie (exécuté partout).

Fuseaux et heure d'été, regroupement « macb », lecture des dates saisies, et
indépendance des dates FAT vis-à-vis du fuseau du poste d'analyse.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import UTC, datetime

import pytest

from argus.core.errors import ValidationError
from argus.forensics import timeline as tl
from argus.forensics import tree, volumes
from argus.forensics.image import open_image

NS = tl.NS
PARIS, DAKAR, UTC_ZONE = tl.zone("Europe/Paris"), tl.zone("Africa/Dakar"), tl.zone("UTC")


def _ns(*args) -> int:
    return int(datetime(*args, tzinfo=UTC).timestamp()) * NS


# --- Fuseaux ------------------------------------------------------------------------


def test_unknown_zone_is_refused():
    with pytest.raises(ValidationError, match="Fuseau inconnu"):
        tl.zone("Afrique/Dakar")


def test_device_local_time_converted_with_daylight_saving():
    # Heure enregistrée par un appareil FAT, conservée comme si elle était UTC.
    winter = _ns(2026, 3, 15, 10, 30)
    summer = _ns(2026, 7, 15, 10, 30)
    assert tl.local_to_utc_ns(winter, DAKAR) == winter  # Dakar : UTC toute l'année
    assert tl.local_to_utc_ns(winter, PARIS) == _ns(2026, 3, 15, 9, 30)  # UTC+1
    assert tl.local_to_utc_ns(summer, PARIS) == _ns(2026, 7, 15, 8, 30)  # UTC+2
    assert tl.local_to_utc_ns(winter + 123_456_789, PARIS) == _ns(2026, 3, 15, 9, 30) + 123_456_789
    assert tl.local_to_utc_ns(0, PARIS) == 0  # date absente


def test_ambiguous_and_missing_local_hours_use_the_earlier_offset():
    # 29 mars 2026, 02:30 n'existe pas à Paris ; 25 octobre 2026, 02:30 existe deux fois.
    assert tl.local_to_utc_ns(_ns(2026, 3, 29, 2, 30), PARIS) == _ns(2026, 3, 29, 1, 30)
    assert tl.local_to_utc_ns(_ns(2026, 10, 25, 2, 30), PARIS) == _ns(2026, 10, 25, 0, 30)


def test_display_formats():
    t = _ns(2026, 7, 15, 8, 30)
    assert tl.format_utc(t) == "2026-07-15T08:30:00Z"
    assert tl.format_utc(t + 5) == "2026-07-15T08:30:00.000000005Z"
    assert tl.format_local(t, PARIS) == "2026-07-15T10:30:00+02:00"
    assert tl.format_local(t, DAKAR) == "2026-07-15T08:30:00+00:00"
    assert tl.format_local(t + 120_000_000, tl.zone("Asia/Kolkata")) == "2026-07-15T14:00:00.120000000+05:30"
    assert tl.format_local(_ns(1969, 12, 31, 23, 0), UTC_ZONE) == "1969-12-31T23:00:00+00:00"


# --- Regroupement macb -------------------------------------------------------------


def test_equal_times_form_one_event():
    t1, t2 = _ns(2026, 1, 1), _ns(2026, 1, 2)
    assert tl.group({"m": t1, "a": t2, "c": t1, "b": t1}) == [(t1, "m.cb"), (t2, ".a..")]
    assert tl.group({"m": t1, "a": t1 + 1, "c": 0, "b": 0}) == [(t1, "m..."), (t1 + 1, ".a..")]  # à la nanoseconde
    assert tl.group({"m": 0, "a": 0, "c": 0, "b": 0}) == []


# --- Dates saisies par l'enquêteur --------------------------------------------------


def test_moments_are_read_in_the_display_zone():
    assert tl.parse_moment("2026-07-15", PARIS) == _ns(2026, 7, 14, 22, 0)
    assert tl.parse_moment("2026-07-15", PARIS, end=True) == _ns(2026, 7, 15, 22, 0) - 1
    assert tl.parse_moment("2026-07-15T10:30", PARIS) == _ns(2026, 7, 15, 8, 30)
    assert tl.parse_moment("2026-07-15T10:30", PARIS, end=True) == _ns(2026, 7, 15, 8, 31) - 1
    assert tl.parse_moment("2026-07-15 10:30:05", DAKAR, end=True) == _ns(2026, 7, 15, 10, 30, 6) - 1
    assert tl.parse_moment("2026-07-15T10:30:00Z", PARIS) == _ns(2026, 7, 15, 10, 30)
    assert tl.parse_moment("2026-07-15T10:30:00+05:30", PARIS) == _ns(2026, 7, 15, 5, 0)
    assert tl.parse_moment("2026-07-15T10:30:00.5", UTC_ZONE) == _ns(2026, 7, 15, 10, 30) + 500_000_000


@pytest.mark.parametrize("text", ["15/07/2026", "2026-13-01", "hier", "2026-07-15T25:00"])
def test_invalid_moments_are_refused(text):
    with pytest.raises(ValidationError):
        tl.parse_moment(text, UTC_ZONE)


def test_path_patterns():
    assert tl.glob_to_like("rapport") == "%rapport%"
    assert tl.glob_to_like("docs/*.pdf") == "docs/%.pdf"
    assert tl.glob_to_like("50%_?") == "50\\%\\__"


# --- FAT : dates indépendantes du fuseau du poste ------------------------------------

PROBE = """
import json, sys
import pytsk3
from argus.forensics import tree, volumes
from argus.forensics.image import open_image
img = open_image(sys.argv[1])
fs, _, _ = volumes.open_fs(img, 0)
raw = int(fs.open("/RAPPORT.TXT").info.meta.mtime)
nodes = {n.path: [n.mtime_ns, n.atime_ns, n.crtime_ns] for n in tree.walk(fs)}
print(json.dumps({"raw": raw, "nodes": nodes}))
"""


def _probe(raw, tz: str) -> dict:
    env = dict(os.environ, TZ=tz)
    out = subprocess.run([sys.executable, "-c", PROBE, str(raw)], env=env, capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def test_fat_times_do_not_depend_on_the_workstation_zone(fat16):
    raw, _ = fat16
    utc, tokyo = _probe(raw, "UTC0"), _probe(raw, "JST-9")
    # The Sleuth Kit convertit l'heure FAT avec le fuseau du poste : 9 heures d'écart entre les deux postes.
    assert utc["raw"] - tokyo["raw"] == 9 * 3600
    # ARGUS conserve l'heure enregistrée sur le disque, quel que soit le poste.
    assert utc["nodes"] == tokyo["nodes"]
    assert utc["nodes"]["RAPPORT.TXT"][0] == _ns(2026, 3, 15, 10, 30)
    assert utc["nodes"]["RAPPORT.TXT"][1] == _ns(2026, 3, 15)  # FAT : date d'accès sans heure


def test_fat16_nodes_are_flagged_local(fat16):
    img = open_image(fat16[0])
    fs, _, _ = volumes.open_fs(img, 0)
    assert tree.is_local_time(fs)
    assert all(n.local_time and n.fn is None for n in tree.walk(fs))
