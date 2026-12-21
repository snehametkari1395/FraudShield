"""Point every service module at a fresh in-memory database for one test."""

import importlib
import pkgutil
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401  (registers every table before create_all)
import app.services
from app.db import Base


def use_memory_database(test_case):
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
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
    test_case.addCleanup(engine.dispose)
    return factory
