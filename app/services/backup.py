"""Encrypted workspace backups that work on SQLite and PostgreSQL alike.

A backup holds every table's rows as JSON, encrypted with a key derived from
the backup password. Packages made before the FraudShield rename held a raw
SQLite file instead; those can still be restored into a SQLite database.
"""

import base64
import hashlib
import json
import os
import sqlite3
import tempfile
from contextlib import closing
from datetime import date, datetime

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from sqlalchemy import Date, DateTime, LargeBinary, delete, insert, select, text

from app.db import ACTIVE_DATABASE_URL, engine

HEADER = b"FRAUDSHIELD-BACKUP-V2\n"
# Raw SQLite-file packages from before the rename (PaperPilot was the first name).
LEGACY_HEADERS = (b"PAPERPILOT-BACKUP-V1\n", b"FRAUDSHIELD-BACKUP-V1\n")


def _metadata():
    from app.models import Base

    return Base.metadata


def _key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200_000)
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def _encode(value):
    if isinstance(value, (datetime, date)):
        return {"$t": "dt" if isinstance(value, datetime) else "d", "v": value.isoformat()}
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"$t": "b", "v": base64.b64encode(bytes(value)).decode("ascii")}
    return value


def _decode(column, value):
    if isinstance(value, dict) and "$t" in value and set(value) == {"$t", "v"}:
        kind, raw = value["$t"], value["v"]
        if kind == "dt":
            return datetime.fromisoformat(raw)
        if kind == "d":
            return date.fromisoformat(raw)
        if kind == "b":
            return base64.b64decode(raw)
    # Tolerate plain strings for date columns.
    if isinstance(value, str) and isinstance(column.type, DateTime):
        return datetime.fromisoformat(value)
    if isinstance(value, str) and isinstance(column.type, Date):
        return date.fromisoformat(value)
    if isinstance(value, str) and isinstance(column.type, LargeBinary):
        return base64.b64decode(value)
    return value


def _split(package: bytes, password: str) -> tuple[bytes, bytes]:
    """(header, decrypted payload) of a package."""
    header = next((h for h in (HEADER, *LEGACY_HEADERS) if package.startswith(h)), None)
    if header is None:
        raise ValueError("This is not a FraudShield backup package.")
    try:
        salt, encrypted = package[len(header):].split(b"\n", 1)
        return header, Fernet(_key(password, salt)).decrypt(encrypted)
    except (InvalidToken, ValueError) as error:
        raise ValueError("Backup password is incorrect or the package is damaged.") from error


def export_database_backup(password: str) -> bytes:
    if len(password) < 12:
        raise ValueError("Backup password must contain at least 12 characters.")
    tables = {}
    with engine.connect() as connection:
        for table in _metadata().sorted_tables:
            rows = connection.execute(select(table)).mappings().all()
            tables[table.name] = [{key: _encode(value) for key, value in row.items()} for row in rows]
    payload = json.dumps({"format": 2, "tables": tables}, separators=(",", ":")).encode("utf-8")
    salt = hashlib.sha256(password.encode("utf-8")).digest()[:16]
    return HEADER + salt + b"\n" + Fernet(_key(password, salt)).encrypt(payload)


def _check_legacy_sqlite(plaintext: bytes) -> dict[str, int]:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        path = os.path.join(folder, "backup.sqlite")
        with open(path, "wb") as file:
            file.write(plaintext)
        try:
            # closing(): sqlite3's own context manager commits but leaves the file open.
            with closing(sqlite3.connect(path)) as connection:
                tables = connection.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchone()[0]
                integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        except sqlite3.DatabaseError as error:
            raise ValueError("The decrypted backup is not a valid SQLite database.") from error
    if integrity != "ok":
        raise ValueError("The decrypted backup failed the SQLite integrity check.")
    return {"tables": tables, "rows": 0}


def validate_database_backup(package: bytes, password: str) -> dict[str, int]:
    header, plaintext = _split(package, password)
    if header in LEGACY_HEADERS:
        return _check_legacy_sqlite(plaintext)
    try:
        data = json.loads(plaintext)
        tables = data["tables"]
    except (ValueError, KeyError, TypeError) as error:
        raise ValueError("The decrypted backup is not a valid FraudShield backup.") from error
    return {"tables": len(tables), "rows": sum(len(rows) for rows in tables.values())}


def restore_database_backup(package: bytes, password: str) -> dict[str, int]:
    validation = validate_database_backup(package, password)
    header, plaintext = _split(package, password)
    if header in LEGACY_HEADERS:
        if not ACTIVE_DATABASE_URL.startswith("sqlite:///"):
            raise ValueError("This older backup is a SQLite file; restore it into a SQLite database.")
        engine.dispose()
        path = ACTIVE_DATABASE_URL.removeprefix("sqlite:///")
        with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False, dir=os.path.dirname(path) or ".") as snapshot:
            snapshot.write(plaintext)
        os.replace(snapshot.name, path)
        return validation

    tables = json.loads(plaintext)["tables"]
    metadata = _metadata()
    with engine.begin() as connection:
        for table in reversed(metadata.sorted_tables):
            connection.execute(delete(table))
        for table in metadata.sorted_tables:
            rows = tables.get(table.name) or []
            columns = {column.name: column for column in table.columns}
            clean = [
                {key: _decode(columns[key], value) for key, value in row.items() if key in columns}
                for row in rows
            ]
            if clean:
                connection.execute(insert(table), clean)
            # PostgreSQL keeps its own id counters; move them past the restored rows.
            if connection.dialect.name == "postgresql" and "id" in columns and clean:
                connection.execute(text(
                    f"SELECT setval(pg_get_serial_sequence('{table.name}', 'id'), "
                    f"(SELECT COALESCE(MAX(id), 1) FROM {table.name}))"
                ))
    return validation
