import pyotp
from sqlalchemy import select

from app.db import SessionLocal
from app.models import UserRecord


def create_totp_secret(username: str) -> tuple[str, str]:
    secret = pyotp.random_base32()
    with SessionLocal() as session:
        record = session.scalar(
            select(UserRecord).where(
                UserRecord.username == username.strip().casefold()
            )
        )
        if record is None:
            raise ValueError("User no longer exists.")
        record.totp_secret = secret
        record.mfa_enabled = False
        session.commit()
    provisioning_uri = pyotp.TOTP(secret).provisioning_uri(
        name=username,
        issuer_name="SentinelDesk",
    )
    return secret, provisioning_uri


def verify_totp(username: str, code: str) -> bool:
    with SessionLocal() as session:
        record = session.scalar(
            select(UserRecord).where(
                UserRecord.username == username.strip().casefold()
            )
        )
        if record is None or not record.totp_secret:
            return False
        return pyotp.TOTP(record.totp_secret).verify(code.strip(), valid_window=1)


def enable_totp(username: str, code: str) -> bool:
    if not verify_totp(username, code):
        return False
    with SessionLocal() as session:
        record = session.scalar(
            select(UserRecord).where(
                UserRecord.username == username.strip().casefold()
            )
        )
        if record is None:
            return False
        record.mfa_enabled = True
        session.commit()
        return True
