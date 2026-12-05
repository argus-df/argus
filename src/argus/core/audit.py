"""Journal d'audit chaîné et sceaux signés.

Chaque entrée contient l'empreinte SHA-256 de la précédente ; son propre hash
couvre tous ses champs, numéro de séquence compris. Modifier, supprimer ou
réordonner une entrée casse la chaîne. Supprimer la fin du journal ne la casse
pas : seul un sceau exporté hors du poste permet de le détecter.

Le journal rend les modifications détectables ; il ne peut pas les empêcher
face à quelqu'un qui contrôle la machine.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from sqlalchemy import select
from sqlalchemy.orm import Session

from argus import __version__
from argus.core import clock, security
from argus.core.authz import Actor
from argus.core.models import AuditEntry, AuditSeal

GENESIS = "0" * 64
HASHED_FIELDS = (
    "seq",
    "ts",
    "actor",
    "actor_level",
    "case_number",
    "evidence_label",
    "action",
    "params",
    "outcome",
    "detail",
    "argus_version",
    "prev_hash",
)


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_hash(fields: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(fields).encode("utf-8")).hexdigest()


def entry_fields(entry: AuditEntry) -> dict[str, Any]:
    return {name: getattr(entry, name) for name in HASHED_FIELDS}


def last_entry(db: Session) -> AuditEntry | None:
    return db.scalar(select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(1))


def append(
    db: Session,
    *,
    actor: Actor | None,
    action: str,
    outcome: str,
    case_number: str | None = None,
    evidence_label: str | None = None,
    params: dict[str, Any] | None = None,
    detail: str = "",
) -> AuditEntry:
    """Ajoute une entrée dans la transaction en cours (l'appelant valide)."""
    last = last_entry(db)
    fields = {
        "seq": 1 if last is None else last.seq + 1,
        "ts": clock.now_iso(),
        "actor": actor.username if actor else "-",
        "actor_level": actor.level if actor else None,
        "case_number": case_number,
        "evidence_label": evidence_label,
        "action": action,
        "params": canonical_json(params or {}),
        "outcome": outcome,
        "detail": detail,
        "argus_version": __version__,
        "prev_hash": GENESIS if last is None else last.entry_hash,
    }
    entry = AuditEntry(**fields, entry_hash=compute_hash(fields))
    db.add(entry)
    db.flush()
    return entry


# --- Vérification ------------------------------------------------------------


@dataclass
class VerifyReport:
    entries: int = 0
    seals_checked: int = 0
    head_seq: int = 0
    head_hash: str = GENESIS
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def verify_chain(db: Session, public_key: Ed25519PublicKey | None = None) -> VerifyReport:
    report = VerifyReport()
    expected_seq, prev_hash = 1, GENESIS
    for entry in db.scalars(select(AuditEntry).order_by(AuditEntry.seq)):
        report.entries += 1
        if entry.seq != expected_seq:
            report.problems.append(f"Entrées manquantes : séquence {expected_seq} attendue, {entry.seq} trouvée.")
        if entry.prev_hash != prev_hash:
            report.problems.append(f"Entrée {entry.seq} : chaînage rompu avec l'entrée précédente.")
        if compute_hash(entry_fields(entry)) != entry.entry_hash:
            report.problems.append(f"Entrée {entry.seq} : contenu modifié après écriture.")
        expected_seq, prev_hash = entry.seq + 1, entry.entry_hash
        report.head_seq, report.head_hash = entry.seq, entry.entry_hash

    if public_key is not None:
        for seal in db.scalars(select(AuditSeal).order_by(AuditSeal.id)):
            report.seals_checked += 1
            report.problems.extend(check_seal(db, seal_to_dict(seal, public_key), public_key))
    return report


# --- Sceaux ------------------------------------------------------------------


def seal_message(seq: int, head_hash: str, ts: str, signer: str) -> bytes:
    return f"ARGUS-SEAL|v1|{seq}|{head_hash}|{ts}|{signer}".encode()


def create_seal(db: Session, actor: Actor, private_key: Ed25519PrivateKey) -> AuditSeal:
    """Signe la tête actuelle du journal. L'appelant journalise et valide."""
    head = last_entry(db)
    if head is None:
        raise ValueError("Journal vide : rien à sceller.")
    ts = clock.now_iso()
    signature = private_key.sign(seal_message(head.seq, head.entry_hash, ts, actor.username)).hex()
    seal = AuditSeal(
        seq=head.seq,
        head_hash=head.entry_hash,
        ts=ts,
        signer=actor.username,
        signature=signature,
        key_fingerprint=security.fingerprint(private_key.public_key()),
    )
    db.add(seal)
    db.flush()
    return seal


def seal_to_dict(seal: AuditSeal, public_key: Ed25519PublicKey) -> dict[str, Any]:
    return {
        "format": "argus-seal-v1",
        "seq": seal.seq,
        "head_hash": seal.head_hash,
        "ts": seal.ts,
        "signer": seal.signer,
        "signature": seal.signature,
        "public_key": security.public_raw_hex(public_key),
        "key_fingerprint": seal.key_fingerprint,
    }


def check_seal(db: Session, seal: dict[str, Any], public_key: Ed25519PublicKey) -> list[str]:
    """Vérifie un sceau (stocké ou exporté) contre la clé de l'installation et le journal."""
    label = f"Sceau de l'entrée {seal.get('seq')} ({seal.get('ts')})"
    problems = []
    if seal.get("public_key") != security.public_raw_hex(public_key):
        problems.append(f"{label} : signé par une autre clé que celle de cette installation.")
    message = seal_message(seal["seq"], seal["head_hash"], seal["ts"], seal["signer"])
    if not security.verify_signature(public_key, seal["signature"], message):
        problems.append(f"{label} : signature invalide.")
    entry = db.get(AuditEntry, seal["seq"])
    if entry is None:
        problems.append(f"{label} : l'entrée scellée n'existe plus, le journal a été tronqué.")
    elif compute_hash(entry_fields(entry)) != seal["head_hash"] or entry.entry_hash != seal["head_hash"]:
        # Contenu recalculé, pas seulement l'empreinte stockée : sinon modifier
        # le texte d'une entrée sans toucher à son hash passerait inaperçu.
        problems.append(f"{label} : l'entrée scellée a été modifiée.")
    return problems
