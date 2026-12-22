"""Lecture d'artefacts du registre Windows, au-dessus de regipy.

Ne lit que des hives déjà extraits de l'image (le service les repère et en lit
les octets). Aucune écriture, aucun process externe. Chaque fonction rend une
liste d'`Artefact` ; une entrée illisible est ignorée, une clé absente rend une
liste vide — la décision de signaler revient au service.

Périmètre (module 1, option « ciblé ») :
- système : version de Windows, nom du poste, fuseau horaire (SOFTWARE + SYSTEM) ;
- clés USB branchées : USBSTOR, avec première et dernière connexion (SYSTEM) ;
- programmes exécutés : UserAssist, avec nombre d'exécutions et dernière exécution (NTUSER.DAT) ;
- comptes : profils (ProfileList, SOFTWARE) et dernière connexion (SAM).
"""

from __future__ import annotations

import codecs
import struct

from regipy.exceptions import RegipyException
from regipy.registry import RegistryHive

from argus.forensics import horodatage as ho
from argus.forensics.artefact import (
    COMPTE,
    DERNIERE_CONNEXION,
    DERNIER_LOGON,
    DERNIERE_EXECUTION,
    ELEVEE,
    EXECUTION,
    FAIBLE,
    MOYENNE,
    PREMIERE_CONNEXION,
    SYSTEME,
    USB,
    Artefact,
)

# GUID des propriétés d'un périphérique où Windows horodate ses connexions.
USB_PROP_GUID = "{83da6326-97a6-4088-9453-a1923f573b29}"
USB_FIRST_INSTALL = "0064"  # première connexion
USB_LAST_ARRIVAL = "0066"  # dernière connexion
USB_LAST_REMOVAL = "0067"  # dernier retrait


# --- Analyse d'octets (pure, testable sans hive) -----------------------------------


def parse_filetime_binary(raw: object) -> int | None:
    """FILETIME sur 8 octets (REG_BINARY petit-boutiste) -> ns depuis 1970."""
    if not isinstance(raw, bytes) or len(raw) < 8:
        return None
    return ho.filetime_to_ns(struct.unpack_from("<Q", raw, 0)[0])


def parse_userassist(raw: object) -> tuple[int | None, int | None]:
    """Valeur UserAssist (Windows 7+, >= 68 octets) -> (nombre d'exécutions, dernière exécution ns)."""
    if not isinstance(raw, bytes) or len(raw) < 68:
        return None, None
    runs = struct.unpack_from("<I", raw, 4)[0]
    last = ho.filetime_to_ns(struct.unpack_from("<Q", raw, 60)[0])
    return runs, last


def decode_userassist_name(name: str) -> str:
    """Le nom d'une entrée UserAssist est codé en ROT13 (les lettres seulement)."""
    return codecs.decode(name, "rot_13") if name else name


def parse_sam_v(blob: object) -> str | None:
    """Nom d'utilisateur dans la structure « V » d'un compte SAM (offsets relatifs à 0xCC)."""
    if not isinstance(blob, bytes) or len(blob) < 0xCC:
        return None
    offset = struct.unpack_from("<I", blob, 0x0C)[0] + 0xCC
    length = struct.unpack_from("<I", blob, 0x10)[0]
    if length == 0 or offset + length > len(blob):
        return None
    try:
        return blob[offset : offset + length].decode("utf-16-le")
    except UnicodeDecodeError:
        return None


def parse_sam_f(blob: object) -> int | None:
    """Dernière connexion dans la structure « F » d'un compte SAM (FILETIME à l'octet 8)."""
    if not isinstance(blob, bytes) or len(blob) < 16:
        return None
    return ho.filetime_to_ns(struct.unpack_from("<Q", blob, 8)[0])


def open_hive(path: str) -> RegistryHive:
    return RegistryHive(path)


def _key(hive: RegistryHive | None, path: str):
    if hive is None:
        return None
    try:
        return hive.get_key(path)
    except RegipyException:
        return None


def _control_set_key(system: RegistryHive | None, subpath: str):
    """Résout CurrentControlSet : renvoie la clé du premier ControlSet qui la porte."""
    if system is None:
        return None
    for path in system.get_control_sets(subpath):
        key = _key(system, path)
        if key is not None:
            return key
    return None


# --- Système -----------------------------------------------------------------------


def windows_version(software: RegistryHive | None) -> list[Artefact]:
    """Version de Windows, propriétaire, date d'installation (hive SOFTWARE)."""
    out: list[Artefact] = []
    cv = _key(software, r"\Microsoft\Windows NT\CurrentVersion")
    if cv is None:
        return out
    champs = [
        ("ProductName", "Édition de Windows"),
        ("DisplayVersion", "Version"),
        ("ReleaseId", "Identifiant de version"),
        ("CurrentBuild", "Numéro de build"),
        ("RegisteredOwner", "Propriétaire enregistré"),
    ]
    for nom, libelle in champs:
        val = cv.get_value(nom)
        if val not in (None, ""):
            out.append(Artefact(SYSTEME, f"CurrentVersion\\{nom}", libelle, str(val), confidence=ELEVEE))
    install = cv.get_value("InstallDate")  # secondes Unix UTC
    if isinstance(install, int) and install:
        out.append(
            Artefact(SYSTEME, "CurrentVersion\\InstallDate", "Installation de Windows", "",
                     ts_ns=install * 1_000_000_000, confidence=ELEVEE)  # fmt: skip
        )
    return out


def poste(system: RegistryHive | None) -> list[Artefact]:
    """Nom du poste et fuseau horaire (hive SYSTEM)."""
    out: list[Artefact] = []
    name_key = _control_set_key(system, r"Control\ComputerName\ComputerName")
    if name_key is not None:
        nom = name_key.get_value("ComputerName")
        if nom:
            out.append(Artefact(SYSTEME, "ComputerName", "Nom du poste", str(nom), confidence=ELEVEE))

    tz = _control_set_key(system, r"Control\TimeZoneInformation")
    if tz is not None:
        zone = tz.get_value("TimeZoneKeyName") or tz.get_value("StandardName")
        if zone:
            out.append(Artefact(SYSTEME, "TimeZoneInformation", "Fuseau horaire du poste", str(zone), confidence=ELEVEE))
    return out


# --- Clés USB ----------------------------------------------------------------------


def _usb_filetime(instance, prop: str) -> int | None:
    """Lit un FILETIME (REG_BINARY 8 octets) sous Properties\\{GUID}\\<prop>."""
    key = _key_chain(instance, ["Properties", USB_PROP_GUID, prop])
    if key is None:
        return None
    return parse_filetime_binary(key.get_value())  # valeur par défaut « (default) »


def _key_chain(key, names: list[str]):
    for name in names:
        if key is None:
            return None
        try:
            key = key.get_subkey(name, raise_on_missing=False)
        except RegipyException:
            return None
    return key


def usb(system: RegistryHive) -> list[Artefact]:
    out: list[Artefact] = []
    usbstor = _control_set_key(system, r"Enum\USBSTOR")
    if usbstor is None:
        return out
    for classe in usbstor.iter_subkeys():  # p. ex. Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00
        for instance in classe.iter_subkeys():  # numéro de série
            serial = instance.name
            subject = f"{classe.name}\\{serial}"
            friendly = instance.get_value("FriendlyName")
            label = str(friendly) if friendly else classe.name
            premiere = _usb_filetime(instance, USB_FIRST_INSTALL)
            derniere = _usb_filetime(instance, USB_LAST_ARRIVAL)
            detail = {"classe": classe.name, "serie": serial, "friendly_name": friendly}
            if premiere is not None:
                out.append(Artefact(USB, subject, label, "première connexion",
                                    ts_ns=premiere, ts_kind=PREMIERE_CONNEXION, confidence=ELEVEE, detail=detail))  # fmt: skip
            if derniere is not None:
                out.append(Artefact(USB, subject, label, "dernière connexion",
                                    ts_ns=derniere, ts_kind=DERNIERE_CONNEXION, confidence=ELEVEE, detail=detail))  # fmt: skip
            if premiere is None and derniere is None:
                # Au moins consigner la présence du périphérique, horodatée par la clé.
                out.append(Artefact(USB, subject, label, "périphérique vu",
                                    ts_ns=ho.filetime_to_ns(instance.header.last_modified),
                                    ts_kind=DERNIERE_CONNEXION, confidence=MOYENNE, detail=detail))  # fmt: skip
    return out


# --- Programmes exécutés (UserAssist) ----------------------------------------------

USERASSIST = r"\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"


def userassist(ntuser: RegistryHive) -> list[Artefact]:
    out: list[Artefact] = []
    root = _key(ntuser, USERASSIST)
    if root is None:
        return out
    for guid in root.iter_subkeys():
        count_key = _key_chain(guid, ["Count"])
        if count_key is None:
            continue
        for value in count_key.get_values():
            name = decode_userassist_name(value.name)
            runs, last = parse_userassist(value.value)
            if runs is None:
                out.append(Artefact(EXECUTION, name, "programme exécuté", "", confidence=FAIBLE))
                continue
            out.append(
                Artefact(EXECUTION, name, "programme exécuté", f"{runs} exécution(s)",
                         ts_ns=last, ts_kind=DERNIERE_EXECUTION, confidence=ELEVEE,
                         detail={"executions": runs, "guid": guid.name})  # fmt: skip
            )
    return out


# --- Comptes -----------------------------------------------------------------------

PROFILE_LIST = r"\Microsoft\Windows NT\CurrentVersion\ProfileList"
SAM_USERS = r"\SAM\Domains\Account\Users"


def profils(software: RegistryHive | None) -> list[Artefact]:
    """Comptes ayant un profil local, par leur SID (ProfileList, hive SOFTWARE)."""
    out: list[Artefact] = []
    profiles = _key(software, PROFILE_LIST)
    if profiles is None:
        return out
    for sid in profiles.iter_subkeys():
        path = sid.get_value("ProfileImagePath")
        if not path:
            continue
        nom = str(path).replace("/", "\\").rstrip("\\").split("\\")[-1]
        out.append(
            Artefact(COMPTE, nom, "profil Windows", str(sid.name),
                     confidence=ELEVEE, detail={"sid": sid.name, "profil": str(path)})  # fmt: skip
        )
    return out


def comptes_sam(sam: RegistryHive | None) -> list[Artefact]:
    """Comptes et dernière connexion lus dans la base SAM."""
    out: list[Artefact] = []
    users = _key(sam, SAM_USERS)
    if users is None:
        return out
    for rid_key in users.iter_subkeys():
        if rid_key.name.lower() == "names":
            continue
        try:
            rid = int(rid_key.name, 16)
        except ValueError:
            continue
        nom = parse_sam_v(rid_key.get_value("V"))
        last = parse_sam_f(rid_key.get_value("F"))
        out.append(
            Artefact(COMPTE, nom or f"RID {rid}", "dernière connexion", f"RID {rid}",
                     ts_ns=last, ts_kind=DERNIER_LOGON, confidence=ELEVEE if nom else MOYENNE,
                     detail={"rid": rid, "nom": nom})  # fmt: skip
        )
    return out
