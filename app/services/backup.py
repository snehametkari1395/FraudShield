import base64
import hashlib
import sqlite3
import tempfile
import os

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from app.config import DATABASE_URL


def _database_path() -> str:
    if not DATABASE_URL.startswith("sqlite:///"):
        raise ValueError("Encrypted backup currently supports SQLite databases only.")
    return DATABASE_URL.removeprefix("sqlite:///")


def _key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=200_000,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def export_database_backup(password: str) -> bytes:
    if len(password) < 12:
        raise ValueError("Backup password must contain at least 12 characters.")
    path = _database_path()
    with sqlite3.connect(path) as source:
        with tempfile.NamedTemporaryFile(suffix=".sqlite") as snapshot:
            snapshot.close()
            backup = sqlite3.connect(snapshot.name)
            source.backup(backup)
            backup.close()
            with open(snapshot.name, "rb") as file:
                plaintext = file.read()
    salt = hashlib.sha256(password.encode("utf-8")).digest()[:16]
    # Include a fixed-size salt marker and a random-independent package header.
    encrypted = Fernet(_key(password, salt)).encrypt(plaintext)
    return b"PAPERPILOT-BACKUP-V1\n" + salt + b"\n" + encrypted


def validate_database_backup(package: bytes, password: str) -> dict[str, int]:
    header = b"PAPERPILOT-BACKUP-V1\n"
    if not package.startswith(header):
        raise ValueError("This is not a SentinelDesk backup package.")
    remainder = package[len(header):]
    salt, encrypted = remainder.split(b"\n", 1)
    try:
        plaintext = Fernet(_key(password, salt)).decrypt(encrypted)
    except (InvalidToken, ValueError) as error:
        raise ValueError("Backup password is incorrect or the package is damaged.") from error
    with tempfile.NamedTemporaryFile(suffix=".sqlite") as snapshot:
        snapshot.write(plaintext)
        snapshot.flush()
        try:
            with sqlite3.connect(snapshot.name) as connection:
                tables = connection.execute(
                    "SELECT COUNT(*) FROM sqlite_master "
                    "WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchone()[0]
                integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        except sqlite3.DatabaseError as error:
            raise ValueError("The decrypted backup is not a valid SQLite database.") from error
    if integrity != "ok":
        raise ValueError("The decrypted backup failed the SQLite integrity check.")
    return {"tables": tables}


def restore_database_backup(package: bytes, password: str) -> dict[str, int]:
    validation = validate_database_backup(package, password)
    header = b"PAPERPILOT-BACKUP-V1\n"
    remainder = package[len(header):]
    salt, encrypted = remainder.split(b"\n", 1)
    plaintext = Fernet(_key(password, salt)).decrypt(encrypted)
    path = _database_path()
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as snapshot:
        snapshot.write(plaintext)
        snapshot_path = snapshot.name
    os.replace(snapshot_path, path)
    return validation
