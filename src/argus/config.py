"""Emplacement de l'espace ARGUS (base, clés, sessions, sceaux)."""

from __future__ import annotations

import getpass
import os
import re
from dataclasses import dataclass
from pathlib import Path


def default_home() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "ARGUS"
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "argus"


@dataclass(frozen=True)
class Paths:
    home: Path

    @property
    def db(self) -> Path:
        return self.home / "argus.db"

    @property
    def keys(self) -> Path:
        return self.home / "keys"

    @property
    def private_key(self) -> Path:
        return self.keys / "signature.key"

    @property
    def public_key(self) -> Path:
        return self.keys / "signature.pub"

    @property
    def sessions(self) -> Path:
        return self.home / "sessions"

    @property
    def seals(self) -> Path:
        return self.home / "seals"

    def session_file(self) -> Path:
        os_user = re.sub(r"[^A-Za-z0-9_.-]", "_", getpass.getuser())
        return self.sessions / f"{os_user}.json"


def resolve_paths(explicit: str | Path | None = None) -> Paths:
    home = explicit or os.environ.get("ARGUS_HOME") or default_home()
    return Paths(Path(home).expanduser().resolve())
