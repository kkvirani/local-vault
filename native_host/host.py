#!/usr/bin/env python3
"""LocalVault Chrome Native Messaging Host (stdin/stdout pipes only — zero networking)."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import signal
import struct
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vault_core import (  # noqa: E402
    CorruptedVaultError,
    InvalidMasterPasswordError,
    KdfParams,
    TotpError,
    VaultCryptoError,
    VaultLockedError,
    VaultSession,
    VaultStorage,
    estimate_entropy_bits,
    generate_passphrase,
    generate_password,
    generate_totp,
    harden_process_memory,
    import_csv_auto,
    strength_label,
)

MAX_INCOMING_BYTES = 8 * 1024 * 1024  # 8 MiB
MAX_OUTGOING_BYTES = 950 * 1024  # Safely below Chrome's 1 MiB native messaging response limit


def read_native_message(stream) -> dict | None:
    """Read one length-prefixed JSON message from stdin. Returns None on EOF."""
    raw_len = stream.read(4)
    if not raw_len or len(raw_len) < 4:
        return None
    msg_len = struct.unpack("@I", raw_len)[0]
    if msg_len == 0 or msg_len > MAX_INCOMING_BYTES:
        raise ValueError(f"Invalid native message length: {msg_len}")
    payload = stream.read(msg_len)
    if len(payload) < msg_len:
        return None
    return json.loads(payload.decode("utf-8"))


def write_native_message(stream, obj: dict) -> None:
    """Write one length-prefixed JSON message to stdout."""
    encoded = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_OUTGOING_BYTES:
        fallback = json.dumps(
            {
                "id": obj.get("id"),
                "ok": False,
                "error": "Response exceeds Chrome Native Messaging 1 MiB limit. Use the CLI for very large backups.",
                "error_code": "MESSAGE_TOO_LARGE",
            },
            separators=(",", ":"),
        ).encode("utf-8")
        encoded = fallback
    stream.write(struct.pack("@I", len(encoded)))
    stream.write(encoded)
    stream.flush()


class NativeHostHandler:
    """Dispatches strictly allowlisted Native Messaging actions against VaultSession."""

    def __init__(self, session: VaultSession, memory_hardened: bool = False) -> None:
        self.session = session
        self.memory_hardened = memory_hardened

    def handle(self, request: dict) -> dict:
        req_id = request.get("id")
        action = str(request.get("action", "")).strip()
        payload = request.get("payload")
        if not isinstance(payload, dict):
            payload = {}

        try:
            data = self._dispatch(action, payload)
            return {"id": req_id, "ok": True, "data": data}
        except VaultLockedError as exc:
            return {
                "id": req_id,
                "ok": False,
                "error": str(exc),
                "error_code": "VAULT_LOCKED",
            }
        except InvalidMasterPasswordError as exc:
            return {
                "id": req_id,
                "ok": False,
                "error": str(exc),
                "error_code": "INVALID_PASSWORD",
            }
        except (CorruptedVaultError, VaultCryptoError) as exc:
            return {
                "id": req_id,
                "ok": False,
                "error": str(exc),
                "error_code": "CRYPTO_ERROR",
            }
        except (TotpError, ValueError, FileExistsError, FileNotFoundError) as exc:
            return {
                "id": req_id,
                "ok": False,
                "error": str(exc),
                "error_code": "INVALID_REQUEST",
            }
        except Exception:
            return {
                "id": req_id,
                "ok": False,
                "error": "Internal native host error",
                "error_code": "INTERNAL_ERROR",
            }

    def _dispatch(self, action: str, payload: dict) -> dict:
        if action in ("ping", "status"):
            st = self.session.status()
            st["memory_hardened"] = self.memory_hardened
            return st

        if action == "init":
            pw = str(payload.get("master_password", ""))
            overwrite = bool(payload.get("overwrite", False))
            return self.session.initialize(pw, overwrite=overwrite)

        if action == "unlock":
            pw = str(payload.get("master_password", ""))
            return self.session.unlock(pw)

        if action == "lock":
            reason = str(payload.get("reason", "manual"))
            self.session.lock(reason=reason)
            return self.session.status()

        if action == "match_origin":
            url = str(payload.get("url", ""))
            matches = self.session.match_entries_for_url(url, include_secrets=False)
            return {"matches": matches}

        if action == "get_credential_for_fill":
            entry_id = str(payload.get("entry_id", ""))
            frame_url = str(payload.get("frame_url", ""))
            cred = self.session.get_credential_for_origin(entry_id, frame_url)
            if cred is None:
                raise ValueError("Entry not found or does not match the active page origin")
            totp_info = None
            if cred.get("totp_secret"):
                try:
                    totp_info = generate_totp(cred["totp_secret"])
                except TotpError:
                    totp_info = None
            return {
                "id": cred["id"],
                "title": cred["title"],
                "username": cred["username"],
                "password": cred["password"],
                "totp": totp_info,
                "http_downgrade_warning": cred["http_downgrade_warning"],
            }

        if action == "list_entries":
            query = str(payload.get("query", ""))
            return {"entries": self.session.list_entries(query=query, include_secrets=False)}

        if action == "get_entry":
            entry_id = str(payload.get("entry_id", ""))
            entry = self.session.get_entry(entry_id)
            if entry is None:
                raise ValueError("Entry not found")
            totp_info = None
            if entry.get("totp_secret"):
                try:
                    totp_info = generate_totp(entry["totp_secret"])
                except TotpError:
                    totp_info = None
            return {"entry": entry, "totp": totp_info}

        if action == "save_entry":
            entry_data = payload.get("entry")
            if not isinstance(entry_data, dict):
                raise ValueError("Missing entry object")
            saved = self.session.save_entry(entry_data)
            return {"entry": saved}

        if action == "delete_entry":
            entry_id = str(payload.get("entry_id", ""))
            deleted = self.session.delete_entry(entry_id)
            return {"deleted": deleted}

        if action == "check_save_candidate":
            page_url = str(payload.get("url", ""))
            username = str(payload.get("username", ""))
            password = str(payload.get("password", ""))
            return self.session.check_save_candidate(page_url, username, password)

        if action == "add_never_save_origin":
            url = str(payload.get("url", ""))
            origins = self.session.add_never_save_origin(url)
            return {"never_save_origins": origins}

        if action == "remove_never_save_origin":
            origin = str(payload.get("origin", ""))
            origins = self.session.remove_never_save_origin(origin)
            return {"never_save_origins": origins}

        if action == "get_totp":
            entry_id = str(payload.get("entry_id", ""))
            if entry_id:
                entry = self.session.get_entry(entry_id)
                if entry is None:
                    raise ValueError("Entry not found")
                secret = entry.get("totp_secret", "")
            else:
                secret = str(payload.get("secret", ""))
            return generate_totp(secret)

        if action == "generate_password":
            mode = str(payload.get("mode", "random"))
            if mode == "passphrase":
                value = generate_passphrase(
                    words=int(payload.get("words", 5)),
                    separator=str(payload.get("separator", "-")),
                    capitalize=bool(payload.get("capitalize", True)),
                    include_number=bool(payload.get("include_number", True)),
                )
            else:
                value = generate_password(
                    length=int(payload.get("length", 20)),
                    upper=bool(payload.get("upper", True)),
                    lower=bool(payload.get("lower", True)),
                    digits=bool(payload.get("digits", True)),
                    symbols=bool(payload.get("symbols", True)),
                    exclude_ambiguous=bool(payload.get("exclude_ambiguous", False)),
                )
            bits = estimate_entropy_bits(value)
            return {"password": value, "entropy_bits": bits, "strength": strength_label(bits)}

        if action == "import_csv":
            csv_text = str(payload.get("csv_text", ""))
            if not csv_text.strip():
                raise ValueError("CSV content is empty")
            return import_csv_auto(self.session, csv_text)

        if action == "export_backup":
            blob = self.session.export_encrypted_blob()
            return {
                "filename": "local-vault-backup.lvault",
                "blob_b64": base64.b64encode(blob).decode("ascii"),
                "size_bytes": len(blob),
            }

        if action == "restore_backup":
            blob_b64 = str(payload.get("blob_b64", ""))
            pw = str(payload.get("master_password", ""))
            try:
                blob = base64.b64decode(blob_b64.encode("ascii"), validate=True)
            except Exception as exc:
                raise ValueError("Invalid base64 backup archive") from exc
            return self.session.restore_encrypted_blob(blob, pw)

        if action == "change_master_password":
            cur = str(payload.get("current_password", ""))
            new = str(payload.get("new_password", ""))
            return self.session.change_master_password(cur, new)

        if action == "get_settings":
            return self.session.get_settings()

        if action == "update_settings":
            updates = payload.get("settings")
            if not isinstance(updates, dict):
                raise ValueError("Missing settings object")
            return self.session.update_settings(updates)

        raise ValueError(f"Unknown action: {action}")


def _build_session() -> VaultSession:
    vault_path = os.environ.get("LOCAL_VAULT_PATH")
    storage = VaultStorage(vault_path) if vault_path else VaultStorage()
    return VaultSession(storage=storage, kdf_params=KdfParams())


def main() -> int:
    memory_hardened = harden_process_memory()
    session = _build_session()
    handler = NativeHostHandler(session, memory_hardened=memory_hardened)

    def _shutdown_handler(_signum, _frame):
        session.lock(reason="signal_shutdown")
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _shutdown_handler)
    signal.signal(signal.SIGINT, _shutdown_handler)

    try:
        while True:
            msg = read_native_message(sys.stdin.buffer)
            if msg is None:
                break
            response = handler.handle(msg)
            write_native_message(sys.stdout.buffer, response)
    finally:
        session.lock(reason="eof_shutdown")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
