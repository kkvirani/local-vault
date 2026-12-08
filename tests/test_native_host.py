"""End-to-end binary-framed subprocess tests for native_host/host.py."""

from __future__ import annotations

import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
HOST_SCRIPT = REPO_ROOT / "native_host" / "host.py"


def send_frame(proc: subprocess.Popen, obj: dict) -> dict:
    raw = json.dumps(obj).encode("utf-8")
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(struct.pack("@I", len(raw)) + raw)
    proc.stdin.flush()

    resp_len_bytes = proc.stdout.read(4)
    if len(resp_len_bytes) < 4:
        raise RuntimeError("Native host closed stdout unexpectedly")
    resp_len = struct.unpack("@I", resp_len_bytes)[0]
    resp_raw = proc.stdout.read(resp_len)
    return json.loads(resp_raw.decode("utf-8"))


class TestNativeHostSubprocess(unittest.TestCase):
    def test_full_native_messaging_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env["LOCAL_VAULT_PATH"] = str(Path(tmp) / "vault.enc")

            proc = subprocess.Popen(
                [sys.executable, str(HOST_SCRIPT)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            try:
                r = send_frame(proc, {"id": 1, "action": "status"})
                self.assertTrue(r["ok"])
                self.assertFalse(r["data"]["initialized"])
                self.assertTrue(r["data"]["locked"])
                if sys.platform.startswith("linux"):
                    self.assertTrue(r["data"]["memory_hardened"])

                r = send_frame(
                    proc,
                    {"id": 2, "action": "init", "payload": {"master_password": "HostMaster#2026"}},
                )
                self.assertTrue(r["ok"])
                self.assertFalse(r["data"]["locked"])

                r = send_frame(
                    proc,
                    {
                        "id": 3,
                        "action": "save_entry",
                        "payload": {
                            "entry": {
                                "title": "GitHub",
                                "urls": ["https://github.com/login"],
                                "username": "alice",
                                "password": "SuperSecretGhPassword!",
                                "totp_secret": "JBSWY3DPEHPK3PXP",
                            }
                        },
                    },
                )
                self.assertTrue(r["ok"])
                entry_id = r["data"]["entry"]["id"]

                # match_origin returns metadata only (NO password!)
                r = send_frame(
                    proc,
                    {"id": 4, "action": "match_origin", "payload": {"url": "https://github.com/session"}},
                )
                self.assertTrue(r["ok"])
                self.assertEqual(len(r["data"]["matches"]), 1)
                self.assertNotIn("password", r["data"]["matches"][0])

                # Origin-verified fill succeeds for matching domain
                r = send_frame(
                    proc,
                    {
                        "id": 5,
                        "action": "get_credential_for_fill",
                        "payload": {"entry_id": entry_id, "frame_url": "https://github.com/login"},
                    },
                )
                self.assertTrue(r["ok"])
                self.assertEqual(r["data"]["password"], "SuperSecretGhPassword!")
                self.assertEqual(len(r["data"]["totp"]["code"]), 6)

                # Cross-origin phishing fill MUST BE REJECTED
                r = send_frame(
                    proc,
                    {
                        "id": 6,
                        "action": "get_credential_for_fill",
                        "payload": {"entry_id": entry_id, "frame_url": "https://evil-github.com/login"},
                    },
                )
                self.assertFalse(r["ok"])

                # Lock -> operations denied
                r = send_frame(proc, {"id": 7, "action": "lock"})
                self.assertTrue(r["ok"])
                self.assertTrue(r["data"]["locked"])

                r = send_frame(proc, {"id": 8, "action": "list_entries"})
                self.assertFalse(r["ok"])
                self.assertEqual(r["error_code"], "VAULT_LOCKED")

                # Wrong password denied; right password unlocks
                r = send_frame(
                    proc,
                    {"id": 9, "action": "unlock", "payload": {"master_password": "WrongPassword!"}},
                )
                self.assertFalse(r["ok"])
                self.assertEqual(r["error_code"], "INVALID_PASSWORD")

                r = send_frame(
                    proc,
                    {"id": 10, "action": "unlock", "payload": {"master_password": "HostMaster#2026"}},
                )
                self.assertTrue(r["ok"])
                self.assertFalse(r["data"]["locked"])
            finally:
                if proc.stdin:
                    proc.stdin.close()
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()
                proc.wait(timeout=5)
                self.assertEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
