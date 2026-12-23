import base64
import hashlib
import unittest
from unittest.mock import patch

from cryptography.fernet import Fernet

from app.models import SupplierRecord
from app.services import backup
from app.services.fraudshield import list_suppliers, save_supplier
from tests.memory_db import use_memory_database

PASSWORD = "correct horse battery"


class BackupTests(unittest.TestCase):
    def setUp(self):
        factory = use_memory_database(self)
        engine_patch = patch.object(backup, "engine", factory.kw["bind"])
        engine_patch.start()
        self.addCleanup(engine_patch.stop)
        self.factory = factory

    def test_round_trip_restores_rows_dates_and_lists(self):
        save_supplier("MedSupply GmbH", ["medsupply.example"], ["DE89370400440532013000"], ["+49 30 1"])
        package = backup.export_database_backup(PASSWORD)
        self.assertTrue(package.startswith(backup.HEADER))

        save_supplier("Second Supplier", ["second.example"], [], [])
        self.assertEqual(len(list_suppliers()), 2)

        result = backup.restore_database_backup(package, PASSWORD)
        suppliers = list_suppliers()
        self.assertEqual([s.name for s in suppliers], ["MedSupply GmbH"])
        self.assertEqual(suppliers[0].known_domains, ["medsupply.example"])
        self.assertIsNotNone(suppliers[0].updated_at)
        self.assertGreaterEqual(result["rows"], 1)

        # New rows still get fresh ids after a restore (matters on PostgreSQL).
        save_supplier("After Restore", ["after.example"], [], [])
        with self.factory() as session:
            ids = [row.id for row in session.query(SupplierRecord).all()]
        self.assertEqual(len(ids), len(set(ids)))

    def test_wrong_password_and_foreign_files_are_rejected(self):
        package = backup.export_database_backup(PASSWORD)
        with self.assertRaisesRegex(ValueError, "password is incorrect"):
            backup.validate_database_backup(package, "wrong password here")
        with self.assertRaisesRegex(ValueError, "not a FraudShield backup"):
            backup.validate_database_backup(b"hello", PASSWORD)

    def test_short_password_is_refused(self):
        with self.assertRaisesRegex(ValueError, "12 characters"):
            backup.export_database_backup("short")

    def test_old_sqlite_file_backups_are_still_recognised(self):
        salt = hashlib.sha256(PASSWORD.encode()).digest()[:16]
        key = backup._key(PASSWORD, salt)
        legacy = b"FRAUDSHIELD-BACKUP-V1\n" + salt + b"\n" + Fernet(key).encrypt(b"not a database")
        with self.assertRaisesRegex(ValueError, "not a valid SQLite database"):
            backup.validate_database_backup(legacy, PASSWORD)
        self.assertTrue(base64.urlsafe_b64decode(key))


if __name__ == "__main__":
    unittest.main()
