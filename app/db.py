from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.config import DATABASE_URL, POSTGRES_URL


class Base(DeclarativeBase):
    pass


ACTIVE_DATABASE_URL = POSTGRES_URL or DATABASE_URL
engine = create_engine(
    ACTIVE_DATABASE_URL,
    connect_args={"check_same_thread": False} if ACTIVE_DATABASE_URL.startswith("sqlite") else {},
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def initialize_database() -> None:
    from app.models import Base

    Base.metadata.create_all(bind=engine)
    _add_missing_columns(Base)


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
