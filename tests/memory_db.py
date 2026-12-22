"""Point every service module at a fresh database for one test.

By default each test gets an in-memory SQLite database. Set
FRAUDSHIELD_TEST_DATABASE_URL (for example postgresql+psycopg://user@host/db)
to run the same tests against PostgreSQL; its tables are emptied per test.
"""

import importlib
import os
import pkgutil
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401  (registers every table before create_all)
import app.services
from app.db import Base


_SHARED_ENGINES = {}


def _test_engine():
    url = os.getenv("FRAUDSHIELD_TEST_DATABASE_URL", "")
    if not url:
        return create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool), True
    if url not in _SHARED_ENGINES:
        engine = create_engine(url)
        Base.metadata.drop_all(engine)
        Base.metadata.create_all(engine)
        _SHARED_ENGINES[url] = engine
    engine = _SHARED_ENGINES[url]
    with engine.begin() as connection:
        names = ", ".join(f'"{table.name}"' for table in Base.metadata.sorted_tables)
        connection.exec_driver_sql(f"TRUNCATE {names} RESTART IDENTITY CASCADE")
    return engine, False


def use_memory_database(test_case):
    engine, owned = _test_engine()
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    for info in pkgutil.iter_modules(app.services.__path__):
        module = importlib.import_module(f"app.services.{info.name}")
        if hasattr(module, "SessionLocal"):
            patcher = patch.object(module, "SessionLocal", factory)
            patcher.start()
            test_case.addCleanup(patcher.stop)
    # Keep the local vector index of tests out of the real app folder.
    import tempfile
    from app.services import vector_rag

    folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    chroma_patch = patch.object(vector_rag, "CHROMA_PATH", folder.name)
    chroma_patch.start()
    test_case.addCleanup(chroma_patch.stop)
    test_case.addCleanup(folder.cleanup)
    if owned:
        test_case.addCleanup(engine.dispose)
    return factory
