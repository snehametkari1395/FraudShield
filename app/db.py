import time

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.config import DATABASE_URL, POSTGRES_URL


class Base(DeclarativeBase):
    pass


ACTIVE_DATABASE_URL = POSTGRES_URL or DATABASE_URL
engine = create_engine(
    ACTIVE_DATABASE_URL,
    # SQLite: wait up to 30 s for a busy database instead of failing at once.
    connect_args={"check_same_thread": False, "timeout": 30} if ACTIVE_DATABASE_URL.startswith("sqlite") else {},
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def initialize_database(attempts: int = 3, wait_seconds: float = 2.0) -> None:
    """Create missing tables and columns, retrying briefly if the database is busy.

    On a hosted app waking from sleep, two starts can set up the database at the
    same moment; one of them then fails with "database is locked" or "table already
    exists". A short retry lets it see the finished tables instead of crashing.
    """
    from app.models import Base

    for attempt in range(1, attempts + 1):
        try:
            Base.metadata.create_all(bind=engine)
            _add_missing_columns(Base)
            return
        except OperationalError:
            if attempt == attempts:
                raise
            time.sleep(wait_seconds * attempt)


def _add_missing_columns(base) -> None:
    """Add columns defined on models but absent from existing tables.

    ``create_all`` never alters existing tables, so databases created by an
    older version would otherwise fail on queries touching new columns.
    """
    inspector = inspect(engine)
    preparer = engine.dialect.identifier_preparer
    with engine.begin() as conn:
        for table in base.metadata.sorted_tables:
            if not inspector.has_table(table.name):
                continue
            existing = {col["name"] for col in inspector.get_columns(table.name)}
            for column in table.columns:
                if column.name in existing:
                    continue
                col_type = column.type.compile(dialect=engine.dialect)
                ddl = f"ALTER TABLE {preparer.quote(table.name)} ADD COLUMN {preparer.quote(column.name)} {col_type}"
                default = column.default.arg if column.default is not None and column.default.is_scalar else None
                if default is not None:
                    literal = column.type.literal_processor(engine.dialect)
                    rendered = literal(default) if literal else repr(default)
                    ddl += f" NOT NULL DEFAULT {rendered}" if not column.nullable else f" DEFAULT {rendered}"
                conn.execute(text(ddl))
