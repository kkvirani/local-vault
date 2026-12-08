"""RFC 6238 TOTP test vectors and otpauth:// URI parser tests."""

from __future__ import annotations

import base64
import unittest

from vault_core.totp import TotpError, generate_totp, parse_totp_input


class TestTotp(unittest.TestCase):
    def test_rfc6238_official_vectors(self):
        # RFC 6238 Appendix B test secrets (ASCII "12345678901234567890" etc.)
        sec_sha1 = base64.b32encode(b"12345678901234567890").decode("ascii")
        sec_sha256 = base64.b32encode(b"12345678901234567890123456789012").decode("ascii")
        sec_sha512 = base64.b32encode(
            b"1234567890123456789012345678901234567890123456789012345678901234"
        ).decode("ascii")

        cases = [
            (59, sec_sha1, "SHA1", "94287082"),
            (59, sec_sha256, "SHA256", "46119246"),
            (59, sec_sha512, "SHA512", "90693936"),
            (1111111109, sec_sha1, "SHA1", "07081804"),
            (1234567890, sec_sha1, "SHA1", "89005924"),
            (20000000000, sec_sha1, "SHA1", "65353130"),
        ]
        for ts, secret, algo, expected in cases:
            uri = f"otpauth://totp/Test:user?secret={secret}&digits=8&period=30&algorithm={algo}"
            res = generate_totp(uri, now=ts)
            self.assertEqual(res["code"], expected)

    def test_base32_with_spaces_and_lowercase(self):
        res = generate_totp("jbsw y3dp ehpk 3pxp", now=1700000000)
        self.assertEqual(len(res["code"]), 6)
        self.assertTrue(res["code"].isdigit())
        self.assertGreaterEqual(res["remaining_seconds"], 1)
        self.assertLessEqual(res["remaining_seconds"], 30)

    def test_invalid_totp_rejected(self):
        with self.assertRaises(TotpError):
            parse_totp_input("!!!NOT_BASE32!!!")
        with self.assertRaises(TotpError):
            parse_totp_input("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP")


if __name__ == "__main__":
    unittest.main()
