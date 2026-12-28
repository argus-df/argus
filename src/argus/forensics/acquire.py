"""Pilotage des outils de référence d'acquisition — lecture seule sur la source.

ARGUS ne réécrit pas l'imagerie : il pilote les outils éprouvés.
  - `ewfacquire` (paquet ewf-tools) produit un conteneur E01, avec les empreintes
    MD5/SHA-1 de la source inscrites dedans ;
  - `dc3dd` produit une image RAW (copie identique octet pour octet) ;
  - `hdparm` et `smartctl` relèvent l'état d'un périphérique bloc.

ARGUS **ne peut pas garantir** un bloqueur d'écriture matériel : il ouvre la source en
lecture seule et laisse l'opérateur déclarer le bloqueur, qui est journalisé. Les
commandes sont lancées sans interpréteur shell (liste d'arguments), la source n'étant
jamais passée à un shell.
"""

from __future__ import annotations

import hashlib
import shutil
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

from argus.core.errors import ArgusError
from argus.forensics.image import ewf_content_digests

CHUNK = 4 * 1024 * 1024


class AcquireError(ArgusError):
    """Un outil d'acquisition est absent ou a échoué (message métier, jamais une trace Python)."""


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def require_tool(name: str) -> None:
    if not tool_available(name):
        raise AcquireError(f"Outil requis introuvable : {name}. Installez-le (paquet Debian/Kali).")


TOOL_FOR_FORMAT = {"ewf": "ewfacquire", "raw": "dc3dd"}


def tool_for(fmt: str) -> str:
    """Outil d'acquisition requis pour un format (« ewf » → ewfacquire, « raw » → dc3dd)."""
    return TOOL_FOR_FORMAT[fmt]


def tool_version(name: str) -> str:
    """Première ligne de la bannière de version, en meilleur effort."""
    for flag in ("-V", "--version"):
        try:
            run = subprocess.run([name, flag], capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            continue
        text = (run.stdout or run.stderr or "").strip()
        if text:
            return text.splitlines()[0].strip()
    return "inconnue"


def _version_only(tool: str, banner: str) -> str:
    """Numéro de version seul : retire le nom de l'outil répété en tête et une queue « started at … »,
    pour éviter « dc3dd dc3dd 7.2.646 started at … » (le nom est déjà stocké à part, dans « tool »)."""
    text = banner.strip()
    idx = text.lower().find(" started")
    if idx != -1:
        text = text[:idx].strip()
    if text.lower().startswith(tool.lower()):
        text = text[len(tool):].strip()
    return text or "inconnue"


def _supprimer(paths) -> None:
    """Supprime les fichiers créés par une acquisition échouée (meilleur effort, jamais fatal)."""
    for p in paths:
        try:
            Path(p).unlink()
        except OSError:
            pass


def classify_source(path: Path) -> str:
    """« bloc » pour un périphérique bloc, « fichier » sinon."""
    try:
        return "bloc" if stat.S_ISBLK(path.stat().st_mode) else "fichier"
    except OSError:
        return "fichier"


@dataclass(frozen=True)
class SourceDigests:
    size: int
    md5: str
    sha1: str
    sha256: str
    sha512: str


def source_digests(path: Path) -> SourceDigests:
    """Empreintes de la source, calculées en lecture seule et en un seul passage.

    Sert à vérifier l'image produite : pour un RAW comme pour un E01, la taille et le
    SHA-256 du contenu doivent être identiques à ceux de la source — l'E01 est relu et
    décodé (voir `forensics.image.ewf_content_digests`), sans se fier à l'empreinte
    inscrite par ewfacquire. Les MD5/SHA-1 inscrits dans l'E01 sont aussi journalisés.
    """
    md5, sha1, sha256, sha512, size = (
        hashlib.md5(), hashlib.sha1(), hashlib.sha256(), hashlib.sha512(), 0,
    )
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK):
            for h in (md5, sha1, sha256, sha512):
                h.update(chunk)
            size += len(chunk)
    return SourceDigests(size, md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest(), sha512.hexdigest())


@dataclass(frozen=True)
class DeviceState:
    model: str | None = None
    serial: str | None = None
    size: int | None = None
    smart: dict | None = None  # {"sante": "...", "hdparm": "...", "smartctl": "..."}


def device_state(path: Path) -> DeviceState:
    """État d'un périphérique bloc via hdparm et smartctl, en meilleur effort.

    N'est jamais fatal : une sortie illisible ou un outil absent laisse les champs
    à None. Ne s'applique pas à une source fichier.
    """
    if classify_source(path) != "bloc":
        return DeviceState()
    model = serial = sante = hdparm_txt = smartctl_txt = None
    size = None
    if tool_available("hdparm"):
        run = subprocess.run(["hdparm", "-I", str(path)], capture_output=True, text=True, timeout=60)
        hdparm_txt = run.stdout
        for line in run.stdout.splitlines():
            low = line.strip().lower()
            if model is None and low.startswith("model number:"):
                model = line.split(":", 1)[1].strip()
            elif serial is None and low.startswith("serial number:"):
                serial = line.split(":", 1)[1].strip()
    if tool_available("smartctl"):
        run = subprocess.run(["smartctl", "-i", "-H", str(path)], capture_output=True, text=True, timeout=60)
        smartctl_txt = run.stdout
        for line in run.stdout.splitlines():
            low = line.strip().lower()
            if model is None and low.startswith("device model:"):
                model = line.split(":", 1)[1].strip()
            elif serial is None and low.startswith("serial number:"):
                serial = line.split(":", 1)[1].strip()
            elif "overall-health" in low:
                sante = line.split(":", 1)[1].strip() if ":" in line else line.strip()
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell() or None
    except OSError:
        size = None
    smart = None
    if sante or hdparm_txt or smartctl_txt:
        smart = {"sante": sante, "hdparm": hdparm_txt, "smartctl": smartctl_txt}
    return DeviceState(model=model, serial=serial, size=size, smart=smart)


@dataclass(frozen=True)
class AcquireResult:
    out_path: Path
    segments: list[Path]
    tool: str
    tool_version: str
    log: str
    content_size: int | None = None  # E01 : taille du contenu relu (RAW : None, vérifié par SHA-256)
    content_sha256: str | None = None  # E01 : SHA-256 du contenu relu avant renommage définitif


def acquire_ewf(
    source: Path,
    target_base: Path,
    *,
    case_number: str,
    description: str,
    label: str,
    examiner: str,
    note: str = "",
    media_flags: str = "physical",
    compression: str = "best",
) -> AcquireResult:
    """Acquiert `source` en conteneur E01 avec ewfacquire (mêmes options que le corpus).

    `-u` : sans interaction (ewfacquire ne relit PAS pour vérifier) ; `-d sha1` : inscrit
    aussi le SHA-1. La vérification est faite par ARGUS, qui relit le contenu du conteneur
    produit (voir services.acquisition). `target_base` est le chemin sans suffixe ;
    ewfacquire ajoute « .E01 ».
    """
    require_tool("ewfacquire")
    # Écriture sous une base provisoire « .partiel » : le nom définitif n'apparaît qu'au succès,
    # et une acquisition interrompue ne laisse jamais de segment portant le nom d'une image finie.
    partiel = target_base.with_name(target_base.name + ".partiel")
    cmd = [
        "ewfacquire", "-u", "-q",
        "-t", str(partiel),
        "-c", compression,
        "-f", "encase6",
        "-d", "sha1",
        "-m", "fixed",
        "-M", media_flags,
        "-C", case_number,
        "-D", description or label,
        "-E", label,
        "-e", examiner or "ARGUS",
        "-N", note or "Acquisition ARGUS DF",
        str(source),
    ]
    try:
        run = subprocess.run(cmd, capture_output=True, text=True)
    except KeyboardInterrupt:
        # Ctrl+C pendant l'acquisition : supprimer les segments partiels de cette exécution avant de
        # relancer l'interruption, pour ne pas laisser un reste qui bloquerait ou tromperait une relance.
        _supprimer(sorted(partiel.parent.glob(f"{partiel.name}.*")))
        raise
    # Tous les segments de CETTE exécution, extension de 3 caractères : .E01…EZZ, puis .FAA…FZZ, etc.
    # (ne pas se limiter à « .E* » — ewfacquire passe à .FAA après .EZZ, soit après 775 segments).
    produits = sorted(
        p for p in partiel.parent.glob(f"{partiel.name}.*")
        if len(p.suffix) == 4 and p.suffix[1:].isalnum()
    )
    if run.returncode != 0:
        _supprimer(produits)
        raise AcquireError(f"ewfacquire a échoué (code {run.returncode}) : {(run.stderr or run.stdout).strip()[:500]}")
    if not Path(f"{partiel}.E01").is_file():
        _supprimer(produits)
        raise AcquireError(f"ewfacquire n'a pas produit {target_base.name}.E01.")
    # Relire le CONTENU du conteneur AVANT de lui donner son nom définitif : ewfacquire peut sortir
    # en code 0 tout en produisant un E01 invalide. Si pyewf ne peut pas l'ouvrir/le lire, on nettoie
    # et on lève une erreur métier (jamais une trace Python) — aucun fichier ne garde le nom définitif,
    # donc la relance n'est pas bloquée par un reste. La taille et le SHA-256 relus servent ensuite à la
    # vérification (voir services.acquisition), sans relecture supplémentaire.
    try:
        content_size, content_sha256 = ewf_content_digests(f"{partiel}.E01")
    except OSError as exc:
        _supprimer(produits)
        raise AcquireError(
            f"Le conteneur E01 produit est illisible ({exc.strerror or exc}). Acquisition abandonnée ; "
            "les fichiers de cette exécution ont été supprimés."
        ) from None
    # Renommer chaque segment « …partiel.EXX » → « …EXX » une fois l'acquisition vérifiée relisible.
    segments = []
    for p in produits:
        final = p.with_name(p.name.replace(partiel.name, target_base.name, 1))
        p.replace(final)
        segments.append(final)
    first = Path(f"{target_base}.E01")
    return AcquireResult(
        first, segments, "ewfacquire", _version_only("ewfacquire", tool_version("ewfacquire")),
        (run.stdout or run.stderr), content_size=content_size, content_sha256=content_sha256,
    )


def acquire_raw(source: Path, target: Path) -> AcquireResult:
    """Acquiert `source` en image RAW avec dc3dd (copie identique, empreintes au vol).

    Écrit sous un nom provisoire « .partiel » renommé seulement après succès ; en cas
    d'échec, ARGUS supprime ce seul fichier (une relance n'est pas bloquée par un reste).
    """
    require_tool("dc3dd")
    partiel = target.with_name(target.name + ".partiel")
    cmd = ["dc3dd", f"if={source}", f"of={partiel}", "hash=md5", "hash=sha1", "hash=sha256"]
    try:
        run = subprocess.run(cmd, capture_output=True, text=True)
    except KeyboardInterrupt:
        # Ctrl+C pendant l'acquisition : supprimer le fichier partiel avant de relancer l'interruption.
        _supprimer([partiel])
        raise
    if run.returncode != 0:
        _supprimer([partiel])
        raise AcquireError(f"dc3dd a échoué (code {run.returncode}) : {(run.stderr or run.stdout).strip()[:500]}")
    if not partiel.is_file():
        raise AcquireError(f"dc3dd n'a pas produit {target.name}.")
    partiel.replace(target)
    # dc3dd écrit sa bannière (version comprise) et son journal sur la sortie d'erreur.
    banner = (run.stderr or run.stdout).strip()
    version = next((ln.strip() for ln in banner.splitlines() if ln.lower().startswith("dc3dd")), tool_version("dc3dd"))
    return AcquireResult(target, [target], "dc3dd", _version_only("dc3dd", version), banner)
