"""
Read, validate and create encrypted account files.

Copyright (C) 2026 William Breaden Madden
SPDX-License-Identifier: GPL-3.0-or-later
"""

import base64
import binascii
import hashlib
import os
import re
from pathlib import Path

import yaml
from cryptography.exceptions import InvalidTag
from cryptography.fernet import InvalidToken

import william_blake_crypto as wbc

PBKDF2_ITERATIONS  = 200000
CODE_LENGTH        = 6
MINIMUM_SALT_BYTES = 16


def read_salt(path: Path) -> bytes:
    """
    Read a strict base64 salt containing at least 16 bytes.
    """
    path = Path(path).expanduser()
    encoded = path.read_text(encoding="utf8").strip()
    try:
        salt = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as error:
        raise ValueError(f"salt file at {path} is not valid base64") from error
    if len(salt) < MINIMUM_SALT_BYTES:
        raise ValueError(f"salt file at {path} must contain at least {MINIMUM_SALT_BYTES} decoded bytes")
    return salt


def derive_key(code: str, salt: bytes) -> bytes:
    """
    Derive an AES-256 key using the stored salt and a six-digit ASCII PIN.
    """
    return _derive_key(code, salt, "sha512")


def _derive_key(code: str, salt: bytes, digest: str) -> bytes:
    if not re.fullmatch(rf"[0-9]{{{CODE_LENGTH}}}", code):
        raise ValueError(f"PIN must contain exactly {CODE_LENGTH} digits (0-9)")
    key_material = hashlib.pbkdf2_hmac(
        digest, code.encode("ascii"), salt, PBKDF2_ITERATIONS, dklen=32
    )
    return base64.urlsafe_b64encode(key_material)


def validate_secrets(content: object) -> dict[str, str]:
    """
    Validate account names and normalise base32 secrets without disclosing values.
    """
    if not isinstance(content, dict) or not content:
        raise ValueError("secrets must be a non-empty mapping of account names to base32 strings")
    secrets = {}
    for index, (name, secret) in enumerate(content.items(), start=1):
        if not isinstance(name, str) or not name.strip() or not name.isprintable():
            raise ValueError(f"account {index} must have a non-empty, printable name")
        name = name.strip()
        if name in secrets:
            raise ValueError(f"account {index} has a duplicate name after trimming whitespace")
        if not isinstance(secret, str) or not secret.strip():
            raise ValueError(f"account {index} must have a non-empty base32 secret")
        encoded = secret.strip().upper()
        if "=" not in encoded:
            encoded += "=" * (-len(encoded) % 8)
        try:
            decoded = base64.b32decode(encoded)
        except (binascii.Error, ValueError) as error:
            raise ValueError(f"account {index} has an invalid base32 secret") from error
        if not decoded:
            raise ValueError(f"account {index} has an empty base32 secret")
        secrets[name] = base64.b32encode(decoded).decode("ascii")
    return secrets


def load_secrets(enc_path: Path, key: bytes) -> dict[str, str]:
    """
    Decrypt and validate accounts without writing plaintext to disk.
    """
    enc_path = Path(enc_path).expanduser()
    if not enc_path.is_file():
        raise FileNotFoundError(f"encrypted secrets file not found at {enc_path}")
    try:
        content = wbc.encrypted_file_to_yaml(key=key, filepath=str(enc_path))
    except InvalidTag as error:
        raise ValueError(
            "incorrect PIN or damaged encrypted secrets file. "
            "For a Fernet store, use --migrate with separate output paths"
        ) from error
    except (yaml.YAMLError, UnicodeError):
        raise ValueError("secrets file must contain an encrypted UTF-8 YAML mapping") from None
    return validate_secrets(content)


def migrate_store(
    code: str,
    secrets_path: Path,
    salt_path: Path,
    new_secrets_path: Path,
    new_salt_path: Path,
) -> None:
    """
    Authenticate a Fernet store and create a separate AES-256-GCM store.

    Retain the PIN and generate a fresh salt. Only migration uses SHA-256.
    """
    key = _derive_key(code, read_salt(salt_path), "sha256")
    try:
        content = wbc.read_fernet_yaml(key=key, filepath=secrets_path)
    except InvalidToken as error:
        raise ValueError("incorrect PIN or invalid Fernet account file") from error
    except (yaml.YAMLError, UnicodeError):
        # YAML parser messages can include decrypted content.
        raise ValueError("secrets file must contain an encrypted UTF-8 YAML mapping") from None
    create_store(content, code, new_secrets_path, new_salt_path)


def create_store(content: dict[str, str], code: str, secrets_path: Path, salt_path: Path) -> None:
    """
    Create an encrypted account file and salt without replacing existing files.
    Files are created with owner-only permissions. If a write fails, files
    created are removed while pre-existing files are preserved.
    """
    secrets_path = Path(secrets_path).expanduser()
    salt_path = Path(salt_path).expanduser()
    if secrets_path.resolve() == salt_path.resolve():
        raise ValueError("the encrypted account file and salt must have different paths")
    accounts = validate_secrets(content)
    salt = os.urandom(MINIMUM_SALT_BYTES)
    key = derive_key(code, salt)
    try:
        token = wbc.encrypt_yaml(key=key, content=accounts)
    finally:
        key = None
        accounts.clear()
    created_paths = []
    try:
        for path, payload in ((salt_path, base64.b64encode(salt)), (secrets_path, token)):
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created_paths.append(path)
            with os.fdopen(descriptor, "wb") as destination:
                destination.write(payload + b"\n")
    except BaseException:
        # Roll back only files exclusively created by this invocation.
        for path in reversed(created_paths):
            path.unlink(missing_ok=True)
        raise
