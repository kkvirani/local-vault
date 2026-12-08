"""Cryptographic tests for scrypt + AES-256-GCM envelope encryption."""

from __future__ import annotations

import json
import struct
import unittest

from vault_core.crypto import (
    CorruptedVaultError,
    InvalidMasterPasswordError,
    KdfParams,
    MAGIC,
    decrypt_vault_bytes,
    encrypt_vault_bytes,
    encrypt_with_session_key,
    zero_bytes,
)

FAST_KDF = KdfParams(n=16384, r=8, p=1, dklen=32)


class TestCrypto(unittest.TestCase):
    def test_default_production_scrypt_128mib_roundtrip(self):
        payload = b'{"entries":[{"title":"GitHub","password":"s3cr3t!"}]}'
        blob, dek, meta = encrypt_vault_bytes(payload, "Correct-Horse-Battery-Staple-99!")
        self.assertEqual(len(dek), 32)
        self.assertEqual(meta["kdf_params"]["n"], 131072)

        decrypted, dek2, _ = decrypt_vault_bytes(blob, "Correct-Horse-Battery-Staple-99!")
        self.assertEqual(decrypted, payload)
        self.assertEqual(bytes(dek), bytes(dek2))
        zero_bytes(dek)
        zero_bytes(dek2)
        self.assertEqual(bytes(dek), b"\x00" * 32)

    def test_session_reencryption_uses_fresh_nonce(self):
        p1 = b'{"v":1}'
        p2 = b'{"v":2,"extra":"updated"}'
        blob1, dek, meta = encrypt_vault_bytes(p1, "MasterPass#2026", kdf_params=FAST_KDF)
        blob2 = encrypt_with_session_key(p2, dek, meta)
        self.assertNotEqual(blob1, blob2)

        dec2, dek2, _ = decrypt_vault_bytes(blob2, "MasterPass#2026")
        self.assertEqual(dec2, p2)
        self.assertEqual(bytes(dek), bytes(dek2))
        zero_bytes(dek)
        zero_bytes(dek2)

    def test_wrong_master_password_rejected(self):
        blob, dek, _ = encrypt_vault_bytes(b"secret", "RightPassword123!", kdf_params=FAST_KDF)
        zero_bytes(dek)
        with self.assertRaises(InvalidMasterPasswordError):
            decrypt_vault_bytes(blob, "WrongPassword123!")

    def test_ciphertext_tamper_detected(self):
        blob, dek, _ = encrypt_vault_bytes(b"top secret vault", "StrongMaster#1", kdf_params=FAST_KDF)
        zero_bytes(dek)
        tampered = bytearray(blob)
        tampered[-1] ^= 0x01  # flip 1 bit in GCM tag
        with self.assertRaises(CorruptedVaultError):
            decrypt_vault_bytes(bytes(tampered), "StrongMaster#1")

    def test_header_aad_tamper_detected(self):
        blob, dek, _ = encrypt_vault_bytes(b"top secret vault", "StrongMaster#1", kdf_params=FAST_KDF)
        zero_bytes(dek)
        header_len = struct.unpack(">I", blob[len(MAGIC) : len(MAGIC) + 4])[0]
        hdr_start = len(MAGIC) + 4
        hdr_end = hdr_start + header_len
        header = json.loads(blob[hdr_start:hdr_end].decode("utf-8"))
        # Tamper with an unrelated header field; AAD binding must catch it
        header["extra_tamper"] = True
        new_hdr = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
        tampered = MAGIC + struct.pack(">I", len(new_hdr)) + new_hdr + blob[hdr_end:]
        with self.assertRaises(CorruptedVaultError):
            decrypt_vault_bytes(tampered, "StrongMaster#1")

    def test_truncated_or_bad_magic_rejected(self):
        with self.assertRaises(CorruptedVaultError):
            decrypt_vault_bytes(b"not-a-vault", "StrongMaster#1")


if __name__ == "__main__":
    unittest.main()
