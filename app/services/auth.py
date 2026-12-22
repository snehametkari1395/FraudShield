import hashlib
import secrets
from dataclasses import dataclass
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from sqlalchemy import select

from app.db import SessionLocal
from app.models import UserRecord


@dataclass(frozen=True)
class AuthUser:
    id: int
    username: str
    display_name: str
    role: str
    mfa_enabled: bool = False


argon_hasher = PasswordHasher()


def _hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        200_000,
    ).hex()
    return f"{salt}${digest}"


def _verify_password(password: str, stored: str) -> bool:
    if stored.startswith("$argon2"):
        try:
            return argon_hasher.verify(stored, password)
        except VerifyMismatchError:
            return False
    try:
        salt, digest = stored.split("$", 1)
    except ValueError:
        return False
    candidate = _hash_password(password, salt).split("$", 1)[1]
    return secrets.compare_digest(candidate, digest)


def create_user(
    username: str,
    password: str,
    display_name: str = "",
    role: str = "User",
) -> AuthUser:
    username = username.strip().casefold()
    if len(username) < 3:
        raise ValueError("Username must contain at least 3 characters.")
    if len(password) < 8:
        raise ValueError("Password must contain at least 8 characters.")
    with SessionLocal() as session:
        existing = session.scalar(
            select(UserRecord).where(UserRecord.username == username)
        )
        if existing:
            raise ValueError("That username already exists.")
        record = UserRecord(
            username=username,
            password_hash=argon_hasher.hash(password),
            display_name=display_name.strip() or username,
            role=(
                role
                if role in {"Staff", "Finance", "Security analyst", "Admin"}
                else "Staff"
            ),
        )
        session.add(record)
        session.commit()
        session.refresh(record)
        return AuthUser(
            id=record.id,
            username=record.username,
            display_name=record.display_name,
            role=record.role,
            mfa_enabled=record.mfa_enabled,
        )


def authenticate_user(username: str, password: str) -> AuthUser | None:
    username = username.strip().casefold()
    with SessionLocal() as session:
        record = session.scalar(
            select(UserRecord).where(
                UserRecord.username == username,
                UserRecord.is_active.is_(True),
            )
        )
        if record is None or not _verify_password(password, record.password_hash):
            return None
        return AuthUser(
            id=record.id,
            username=record.username,
            display_name=record.display_name,
            role=record.role,
            mfa_enabled=record.mfa_enabled,
        )


ROLES = ["Staff", "Finance", "Security analyst", "Admin"]


def _active_admin_count(session) -> int:
    return len(
        session.scalars(
            select(UserRecord.id).where(
                UserRecord.role == "Admin", UserRecord.is_active.is_(True)
            )
        ).all()
    )


def admin_exists() -> bool:
    with SessionLocal() as session:
        return _active_admin_count(session) > 0


def register_user(username: str, password: str, display_name: str = "") -> AuthUser:
    """Self-service sign-up.

    The role is never chosen by the person signing up: while the workspace
    has no active Admin, the new account becomes the Admin (first-run setup);
    afterwards every sign-up is Staff and an Admin assigns other roles.
    """
    role = "Staff" if admin_exists() else "Admin"
    return create_user(username, password, display_name=display_name, role=role)


def list_users() -> list[dict]:
    with SessionLocal() as session:
        return [
            {
                "id": record.id,
                "username": record.username,
                "display_name": record.display_name,
                "role": record.role,
                "is_active": record.is_active,
                "mfa_enabled": record.mfa_enabled,
                "email": record.email or "",
            }
            for record in session.scalars(
                select(UserRecord).order_by(UserRecord.username)
            ).all()
        ]


def update_user_access(user_id: int, role: str, is_active: bool, acting_user_id: int | None = None) -> None:
    """Change a user's role or active flag, keeping at least one active Admin."""
    if role not in ROLES:
        raise ValueError("Unsupported role.")
    with SessionLocal() as session:
        record = session.get(UserRecord, user_id)
        if record is None:
            raise ValueError("User no longer exists.")
        if acting_user_id == user_id and not is_active:
            raise ValueError("You cannot deactivate your own account.")
        removes_admin = record.role == "Admin" and record.is_active and (
            role != "Admin" or not is_active
        )
        if removes_admin and _active_admin_count(session) <= 1:
            raise ValueError("At least one active Admin is required.")
        before = (record.role, record.is_active)
        record.role = role
        record.is_active = is_active
        target = record.username
        actor = session.get(UserRecord, acting_user_id).username if acting_user_id else ""
        session.commit()
    if before != (role, is_active):
        from app.services.documents import add_audit_entry

        add_audit_entry(
            "user_access_changed", "user", user_id,
            f"{target}: {before[0]} -> {role}" + ("" if is_active else " (deactivated)"), actor=actor,
        )


if __name__ == "__main__":
    # Recovery: python -m app.services.auth set-role <username> <role>
    import sys

    from app.db import initialize_database

    initialize_database()
    if len(sys.argv) == 4 and sys.argv[1] == "set-role":
        _, _, target, new_role = sys.argv
        with SessionLocal() as session:
            user = session.scalar(
                select(UserRecord).where(UserRecord.username == target.casefold())
            )
            if user is None:
                raise SystemExit(f"No user named {target}.")
            if new_role not in ROLES:
                raise SystemExit(f"Role must be one of: {', '.join(ROLES)}.")
            user.role = new_role
            session.commit()
        print(f"{target} is now {new_role}.")
    else:
        raise SystemExit("Usage: python -m app.services.auth set-role <username> <role>")


EMAIL_PATTERN = __import__("re").compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def find_user_by_email(email: str) -> AuthUser | None:
    """The active account linked to this email, for Google or Microsoft sign-in."""
    email = (email or "").strip().casefold()
    if not EMAIL_PATTERN.match(email):
        return None
    with SessionLocal() as session:
        records = session.scalars(
            select(UserRecord).where(UserRecord.email == email, UserRecord.is_active.is_(True))
        ).all()
        if len(records) != 1:  # none, or ambiguous: never guess which account
            return None
        record = records[0]
        return AuthUser(id=record.id, username=record.username, display_name=record.display_name,
                        role=record.role, mfa_enabled=record.mfa_enabled)


def set_user_email(user_id: int, email: str, acting_user_id: int | None = None) -> None:
    """Link a work email to an account (empty to unlink). Each email belongs to one account."""
    email = (email or "").strip().casefold()
    if email and not EMAIL_PATTERN.match(email):
        raise ValueError("That doesn't look like an email address.")
    with SessionLocal() as session:
        record = session.get(UserRecord, user_id)
        if record is None:
            raise ValueError("User no longer exists.")
        if email and session.scalar(select(UserRecord.id).where(UserRecord.email == email, UserRecord.id != user_id)):
            raise ValueError("Another account already uses that email.")
        before = record.email or ""
        record.email = email
        target = record.username
        actor = session.get(UserRecord, acting_user_id).username if acting_user_id else ""
        session.commit()
    if before != email:
        from app.services.documents import add_audit_entry

        add_audit_entry("user_email_changed", "user", user_id, f"{target}: sign-in email {'set' if email else 'removed'}",
                        actor=actor)
