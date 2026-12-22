"""Forme commune d'un artefact, partagée par les parseurs (registre, navigateurs).

Un parseur ne touche jamais la base de données : il rend des `Artefact`, que le
service (services.artefacts) enregistre ensuite comme lignes `ArtifactRecord`.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Familles (valeur de ArtifactRecord.family). Le registre en alimente quatre,
# les navigateurs deux.
SYSTEME = "systeme"
USB = "usb"
EXECUTION = "execution"
COMPTE = "compte"
NAVIGATION = "navigation"
TELECHARGEMENT = "telechargement"

# Natures d'horodatage (ArtifactRecord.ts_kind).
PREMIERE_CONNEXION = "premiere_connexion"
DERNIERE_CONNEXION = "derniere_connexion"
DERNIERE_EXECUTION = "derniere_execution"
DERNIER_LOGON = "dernier_logon"
VISITE = "visite"
FIN_TELECHARGEMENT = "fin_telechargement"

ELEVEE, MOYENNE, FAIBLE = "elevee", "moyenne", "faible"


@dataclass(frozen=True)
class Artefact:
    family: str
    subject: str  # clé/chemin logique : instance d'une clé USB, chemin d'un programme, URL…
    label: str = ""  # nom lisible
    value: str = ""
    ts_ns: int | None = None  # UTC, ns depuis 1970
    ts_kind: str | None = None
    confidence: str | None = None
    detail: dict = field(default_factory=dict)  # champs bruts, sérialisés en JSON par le service
