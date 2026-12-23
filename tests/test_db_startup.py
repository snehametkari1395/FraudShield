from unittest import mock

import pytest
from sqlalchemy.exc import OperationalError

from app import db


def _busy():
    return OperationalError("CREATE TABLE ...", {}, Exception("database is locked"))


def test_initialize_database_retries_when_busy():
    with mock.patch("app.models.Base.metadata.create_all", side_effect=[_busy(), None]) as create_all, \
            mock.patch.object(db, "_add_missing_columns") as add_columns:
        db.initialize_database(wait_seconds=0)
    assert create_all.call_count == 2
    add_columns.assert_called_once()


def test_initialize_database_gives_up_after_the_last_attempt():
    with mock.patch("app.models.Base.metadata.create_all", side_effect=_busy()), \
            mock.patch.object(db, "_add_missing_columns"):
        with pytest.raises(OperationalError):
            db.initialize_database(attempts=3, wait_seconds=0)
