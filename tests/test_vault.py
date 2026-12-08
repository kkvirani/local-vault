"""Tests for vault CRUD, permissions, rolling backups, password history, and eTLD+1 matching."""

from __future__ import annotations

from pathlib import Path
import stat
import tempfile
import time
import unittest

from vault_core.crypto import InvalidMasterPasswordError, KdfParams
from vault_core.domain import get_registrable_domain, match_url_score
from vault_core.vault import VaultLockedError, VaultSession, VaultStorage

FAST_KDF = KdfParams(n=16384, r=8, p=1, dklen=32)


class TestDomainAndVault(unittest.TestCase):
    def test_etld_plus_one_and_anti_phishing(self):
        self.assertEqual(get_registrable_domain("accounts.google.com"), "google.com")
        self.assertEqual(get_registrable_domain("login.bbc.co.uk"), "bbc.co.uk")
        self.assertEqual(get_registrable_domain("app.example.com.au"), "example.com.au")
        self.assertEqual(get_registrable_domain("localhost"), "localhost")

        # Exact origin & subdomain matches
        score, warn = match_url_score("https://github.com/login", "https://github.com/session")
        self.assertEqual(score, 100)
        self.assertFalse(warn)

        score, warn = match_url_score("https://google.com", "https://accounts.google.com/signin")
        self.assertEqual(score, 60)
        self.assertFalse(warn)

        # Anti-phishing negative cases
        self.assertEqual(match_url_score("https://google.com", "https://evil-google.com")[0], 0)
        self.assertEqual(match_url_score("https://google.com", "https://google.com.evil.net")[0], 0)
        self.assertEqual(match_url_score("https://app.github.io", "https://other.github.io")[0], 0)
        self.assertEqual(match_url_score("https://bbc.co.uk", "https://evil.co.uk")[0], 0)
        self.assertEqual(match_url_score("https://github.com", "javascript:alert(1)")[0], 0)

        # HTTPS -> HTTP downgrade warning
        score, warn = match_url_score("https://bank.example.com", "http://bank.example.com/login")
        self.assertGreater(score, 0)
        self.assertTrue(warn)

        # Localhost port isolation
        self.assertEqual(match_url_score("http://localhost:3000", "http://localhost:3000/login")[0], 100)
        self.assertEqual(match_url_score("http://localhost:3000", "http://localhost:8080/login")[0], 0)

    def test_vault_lifecycle_permissions_history_and_backups(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = Path(tmp) / "vault.enc"
            session = VaultSession(VaultStorage(vault_path), kdf_params=FAST_KDF)

            self.assertFalse(session.is_initialized)
            session.initialize("MySuperMaster#2026")
            self.assertTrue(vault_path.is_file())

            # Strict 0600 file permissions & 0700 parent dir
            file_mode = stat.S_IMODE(vault_path.stat().st_mode)
            dir_mode = stat.S_IMODE(vault_path.parent.stat().st_mode)
            self.assertEqual(file_mode, 0o600)
            self.assertEqual(dir_mode, 0o700)

            # Save entry + update password to check password history
            saved = session.save_entry(
                {
                    "title": "GitHub",
                    "urls": ["https://github.com/login"],
                    "username": "alice",
                    "password": "OldPassword1!",
                    "totp_secret": "JBSWY3DPEHPK3PXP",
                }
            )
            updated = session.save_entry({**saved, "password": "NewPassword2!"})
            self.assertEqual(len(updated["password_history"]), 1)
            self.assertEqual(updated["password_history"][0]["password"], "OldPassword1!")

            # Rolling backup created on modification
            backups = list((Path(tmp) / "backups").glob("vault.*.enc"))
            self.assertGreaterEqual(len(backups), 1)
            self.assertEqual(stat.S_IMODE(backups[0].stat().st_mode), 0o600)

            # Match origin returns metadata without password
            matches = session.match_entries_for_url("https://github.com/settings")
            self.assertEqual(len(matches), 1)
            self.assertNotIn("password", matches[0])
            self.assertTrue(matches[0]["has_totp"])

            # Origin-verified credential fill rejects phishing domain
            self.assertIsNotNone(session.get_credential_for_origin(saved["id"], "https://github.com/login"))
            self.assertIsNone(session.get_credential_for_origin(saved["id"], "https://evil-github.com/login"))

            # Lock prevents all access
            session.lock()
            with self.assertRaises(VaultLockedError):
                session.list_entries()

            # Unlock and change master password
            session.unlock("MySuperMaster#2026")
            session.change_master_password("MySuperMaster#2026", "BrandNewMaster#2027")
            session.lock()

            with self.assertRaises(InvalidMasterPasswordError):
                session.unlock("MySuperMaster#2026")
            session.unlock("BrandNewMaster#2027")
            self.assertEqual(len(session.list_entries()), 1)
            session.lock()

    def test_save_candidate_and_never_save(self):
        with tempfile.TemporaryDirectory() as tmp:
            session = VaultSession(VaultStorage(Path(tmp) / "vault.enc"), kdf_params=FAST_KDF)
            session.initialize("MasterPass#9999")

            c1 = session.check_save_candidate("https://app.example.com/login", "alice", "Pass1!")
            self.assertEqual(c1["action"], "save")

            session.save_entry(
                {"title": "Example", "urls": ["https://app.example.com"], "username": "alice", "password": "Pass1!"}
            )
            c2 = session.check_save_candidate("https://app.example.com/login", "alice", "Pass1!")
            self.assertEqual(c2["action"], "ignore")

            c3 = session.check_save_candidate("https://app.example.com/login", "alice", "Pass2!")
            self.assertEqual(c3["action"], "update")

            session.add_never_save_origin("https://app.example.com/login")
            c4 = session.check_save_candidate("https://app.example.com/login", "bob", "Pass3!")
            self.assertEqual(c4["action"], "ignore")
            session.lock()

    def test_large_vault_domain_index_speed_and_sync(self):
        with tempfile.TemporaryDirectory() as tmp:
            session = VaultSession(VaultStorage(Path(tmp) / "vault.enc"), kdf_params=FAST_KDF)
            session.initialize("IndexMaster#2026")

            bulk = [
                {
                    "title": f"Service {i}",
                    "urls": [f"https://service{i}.example{i % 500}.com/login"],
                    "username": f"user{i}",
                    "password": f"Pass!{i}",
                }
                for i in range(2000)
            ]
            bulk.append(
                {
                    "title": "Target Portal",
                    "urls": ["https://auth.target-corp.co.uk/signin"],
                    "username": "alice",
                    "password": "TargetPass!99",
                }
            )
            session.save_entries_bulk(bulk)

            t0 = time.perf_counter()
            for _ in range(100):
                matches = session.match_entries_for_url("https://app.target-corp.co.uk/home")
            elapsed_ms = (time.perf_counter() - t0) * 1000.0

            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0]["title"], "Target Portal")
            # 100 lookups across 2,001 entries should complete in well under 50ms
            self.assertLess(elapsed_ms, 50.0)

            # Deleting keeps index synced
            session.delete_entry(matches[0]["id"])
            self.assertEqual(session.match_entries_for_url("https://app.target-corp.co.uk/home"), [])
            session.lock()
            self.assertEqual(len(session._domain_index), 0)


if __name__ == "__main__":
    unittest.main()
