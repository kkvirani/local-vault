"""Tests for Chrome & Bitwarden CSV import and encrypted backup/restore."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from vault_core.crypto import KdfParams
from vault_core.importer import detect_csv_format, import_csv_auto
from vault_core.vault import VaultSession, VaultStorage

FAST_KDF = KdfParams(n=16384, r=8, p=1, dklen=32)

CHROME_CSV = """name,url,username,password,note
GitHub,https://github.com/login,alice,GhPass!123,Work account
Example,https://example.com,bob,ExPass!456,
"""

BITWARDEN_CSV = """folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
Work,1,login,GitLab,Dev server,,0,https://gitlab.com,alice,GlPass!789,JBSWY3DPEHPK3PXP
Personal,0,note,WiFi Note,Not a login,,0,,,,
"""


class TestImporterAndBackup(unittest.TestCase):
    def test_chrome_and_bitwarden_import_with_dedupe(self):
        self.assertEqual(detect_csv_format(CHROME_CSV), "chrome")
        self.assertEqual(detect_csv_format(BITWARDEN_CSV), "bitwarden")

        with tempfile.TemporaryDirectory() as tmp:
            session = VaultSession(VaultStorage(Path(tmp) / "vault.enc"), kdf_params=FAST_KDF)
            session.initialize("ImportMaster#1")

            r1 = import_csv_auto(session, CHROME_CSV)
            self.assertEqual(r1["format"], "chrome")
            self.assertEqual(r1["added"], 2)
            self.assertEqual(r1["skipped_duplicates"], 0)

            # Re-importing skips duplicates
            r2 = import_csv_auto(session, CHROME_CSV)
            self.assertEqual(r2["added"], 0)
            self.assertEqual(r2["skipped_duplicates"], 2)

            # Bitwarden skips non-login note row and preserves TOTP + favorite
            r3 = import_csv_auto(session, BITWARDEN_CSV)
            self.assertEqual(r3["format"], "bitwarden")
            self.assertEqual(r3["added"], 1)
            entries = session.list_entries(query="GitLab", include_secrets=True)
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["totp_secret"], "JBSWY3DPEHPK3PXP")
            self.assertTrue(entries[0]["favorite"])

            # Export encrypted backup and restore into a brand new vault location
            backup_blob = session.export_encrypted_blob()
            session.lock()

            session2 = VaultSession(VaultStorage(Path(tmp) / "restored.enc"), kdf_params=FAST_KDF)
            st = session2.restore_encrypted_blob(backup_blob, "ImportMaster#1")
            self.assertEqual(st["entry_count"], 3)
            session2.lock()


if __name__ == "__main__":
    unittest.main()
