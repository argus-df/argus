"""Mots de passe (Argon2id), jetons de session et clé de signature (Ed25519)."""

from __future__ import annotations

import hashlib
import secrets
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from argus.core.errors import ValidationError

MIN_PASSWORD_LENGTH = 12
_hasher = PasswordHasher()  # Argon2id, paramètres par défaut d'argon2-cffi


def check_password_policy(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(f"Le mot de passe doit contenir au moins {MIN_PASSWORD_LENGTH} caractères.")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


_dummy_hash_cache: str | None = None


def dummy_hash() -> str:
    """Empreinte factice, aux mêmes paramètres Argon2id, calculée une fois puis mise en cache.

    Elle sert à toujours exécuter une vérification Argon2id à la connexion, même quand le compte est
    inconnu ou désactivé, pour que le temps de réponse ne révèle pas l'existence d'un compte.
    """
    global _dummy_hash_cache
    if _dummy_hash_cache is None:
        _dummy_hash_cache = _hasher.hash("mot-de-passe-factice-argus")
    return _dummy_hash_cache


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# --- Clé de signature de l'installation -------------------------------------


def generate_signing_key(private_path: Path, public_path: Path, passphrase: str) -> str:
    """Crée la paire de clés ; la clé privée est chiffrée par la phrase de passe."""
    check_password_policy(passphrase)
    key = Ed25519PrivateKey.generate()
    private_path.parent.mkdir(parents=True, exist_ok=True)
    private_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(passphrase.encode()),
        )
    )
    public_path.write_bytes(public_pem(key.public_key()))
    return fingerprint(key.public_key())


def load_private_key(path: Path, passphrase: str) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), passphrase.encode())
    except (ValueError, TypeError) as exc:
        raise ValidationError("Phrase de passe de la clé de signature incorrecte.") from exc
    assert isinstance(key, Ed25519PrivateKey)
    return key


def load_public_key(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    assert isinstance(key, Ed25519PublicKey)
    return key


def public_pem(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def public_raw_hex(key: Ed25519PublicKey) -> str:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def public_key_from_hex(value: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(value))


def fingerprint(key: Ed25519PublicKey) -> str:
    return hashlib.sha256(bytes.fromhex(public_raw_hex(key))).hexdigest()


def verify_signature(key: Ed25519PublicKey, signature_hex: str, message: bytes) -> bool:
    try:
        key.verify(bytes.fromhex(signature_hex), message)
        return True
    except (InvalidSignature, ValueError):
        return False
