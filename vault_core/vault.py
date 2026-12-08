"""Encrypted local vault storage, session lifecycle, CRUD, and origin matching."""

from __future__ import annotations

from datetime import datetime, timezone
import gc
import json
import os
from pathlib import Path
import shutil
import time
import uuid

from .crypto import (
    CorruptedVaultError,
    InvalidMasterPasswordError,
    KdfParams,
    decrypt_vault_bytes,
    encrypt_vault_bytes,
    encrypt_with_session_key,
    zero_bytes,
)
from .domain import get_registrable_domain, match_url_score, normalize_origin, parse_url

DEFAULT_VAULT_DIR = Path.home() / ".local" / "share" / "local-vault"
DEFAULT_VAULT_PATH = DEFAULT_VAULT_DIR / "vault.enc"
MAX_PASSWORD_HISTORY = 5
MAX_ROLLING_BACKUPS = 5


class VaultLockedError(RuntimeError):
    """Raised when an operation requires an unlocked vault."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _default_vault_data() -> dict:
    now = _utc_now()
    return {
        "schema_version": 1,
        "created_at": now,
        "updated_at": now,
        "settings": {
            "auto_lock_minutes": 15,
            "clipboard_clear_seconds": 30,
            "default_password_length": 20,
        },
        "never_save_origins": [],
        "entries": [],
    }


def _normalize_entry(entry: dict, existing: dict | None = None) -> dict:
    now = _utc_now()
    raw_urls = entry.get("urls", [])
    if isinstance(raw_urls, str):
        raw_urls = [u.strip() for u in raw_urls.splitlines() if u.strip()]
    urls = [u.strip() for u in raw_urls if isinstance(u, str) and u.strip()]

    raw_tags = entry.get("tags", [])
    if isinstance(raw_tags, str):
        raw_tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
    tags = [t.strip() for t in raw_tags if isinstance(t, str) and t.strip()]

    password = str(entry.get("password", ""))
    history = list((existing or {}).get("password_history", []))
    if existing and existing.get("password") and existing.get("password") != password:
        history.insert(0, {"password": existing["password"], "changed_at": now})
        history = history[:MAX_PASSWORD_HISTORY]

    title = str(entry.get("title", "")).strip()
    if not title and urls:
        parsed = parse_url(urls[0])
        title = parsed.host if parsed else urls[0]
    if not title:
        title = "Untitled Login"

    return {
        "id": (existing or {}).get("id") or str(entry.get("id") or uuid.uuid4()),
        "title": title,
        "urls": urls,
        "username": str(entry.get("username", "")),
        "password": password,
        "totp_secret": str(entry.get("totp_secret", "")).strip(),
        "notes": str(entry.get("notes", "")),
        "tags": tags,
        "favorite": bool(entry.get("favorite", False)),
        "password_history": history,
        "created_at": (existing or {}).get("created_at") or now,
        "updated_at": now,
    }


class VaultStorage:
    """Manages atomic 0600 file persistence and rolling encrypted backups."""

    def __init__(self, vault_path: Path | str | None = None) -> None:
        self.vault_path = Path(vault_path) if vault_path else DEFAULT_VAULT_PATH
        self.backup_dir = self.vault_path.parent / "backups"

    def exists(self) -> bool:
        return self.vault_path.is_file()

    def ensure_dirs(self) -> None:
        self.vault_path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.vault_path.parent, 0o700)
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.backup_dir, 0o700)

    def read_blob(self) -> bytes:
        if not self.exists():
            raise FileNotFoundError(f"Vault file does not exist: {self.vault_path}")
        return self.vault_path.read_bytes()

    def write_blob_atomic(self, blob: bytes, create_backup: bool = True) -> None:
        self.ensure_dirs()
        if create_backup and self.exists():
            self._create_rolling_backup()

        tmp_path = self.vault_path.parent / f".{self.vault_path.name}.{os.getpid()}.tmp"
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.chmod(tmp_path, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(blob)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, self.vault_path)
            os.chmod(self.vault_path, 0o600)
            # fsync parent directory for crash durability
            dir_fd = os.open(self.vault_path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except Exception:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            raise

    def _create_rolling_backup(self) -> None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = self.backup_dir / f"vault.{stamp}.{os.getpid()}.enc"
        shutil.copy2(self.vault_path, dest)
        os.chmod(dest, 0o600)

        backups = sorted(
            self.backup_dir.glob("vault.*.enc"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        for old in backups[MAX_ROLLING_BACKUPS:]:
            try:
                old.unlink()
            except OSError:
                pass


class VaultSession:
    """In-memory unlocked vault state with automatic inactivity lock & zeroization."""

    def __init__(
        self,
        storage: VaultStorage | None = None,
        kdf_params: KdfParams | None = None,
    ) -> None:
        self.storage = storage or VaultStorage()
        self.kdf_params = kdf_params or KdfParams()
        self._dek: bytearray | None = None
        self._envelope_meta: dict | None = None
        self._data: dict | None = None
        self._domain_index: dict[str, list[dict]] = {}
        self._last_activity: float = 0.0
        self._locked_reason: str = "locked"
        self._failed_unlock_attempts: int = 0
        self._next_unlock_allowed: float = 0.0

    def _rebuild_domain_index(self) -> None:
        """Build an O(1) registrable-domain lookup table for fast origin matching."""
        index: dict[str, list[dict]] = {}
        if not self._data:
            self._domain_index = index
            return
        for entry in self._data.get("entries", []):
            seen_keys: set[str] = set()
            for raw_url in entry.get("urls", []):
                parsed = parse_url(raw_url)
                if not parsed or parsed.scheme not in {"http", "https"}:
                    continue
                reg = get_registrable_domain(parsed.host)
                if reg and reg not in seen_keys:
                    seen_keys.add(reg)
                    index.setdefault(reg, []).append(entry)
        self._domain_index = index

    @property
    def is_initialized(self) -> bool:
        return self.storage.exists()

    @property
    def is_unlocked(self) -> bool:
        self.check_auto_lock()
        return self._dek is not None and self._data is not None

    @property
    def locked_reason(self) -> str:
        return self._locked_reason

    def touch(self) -> None:
        self._last_activity = time.monotonic()

    def check_auto_lock(self) -> bool:
        """Lock automatically if inactivity exceeded auto_lock_minutes. Returns True if locked."""
        if self._dek is None or self._data is None:
            return False
        timeout_min = int(self._data.get("settings", {}).get("auto_lock_minutes", 15))
        if timeout_min <= 0:
            return False
        elapsed = time.monotonic() - self._last_activity
        if elapsed >= timeout_min * 60:
            self.lock(reason="auto_lock_timeout")
            return True
        return False

    def _require_unlocked(self) -> dict:
        self.check_auto_lock()
        if self._dek is None or self._data is None or self._envelope_meta is None:
            raise VaultLockedError("Vault is locked")
        self.touch()
        return self._data

    def status(self) -> dict:
        self.check_auto_lock()
        unlocked = self._dek is not None and self._data is not None
        settings = (self._data or {}).get("settings", {})
        return {
            "initialized": self.is_initialized,
            "locked": not unlocked,
            "locked_reason": "" if unlocked else self._locked_reason,
            "entry_count": len(self._data.get("entries", [])) if unlocked else 0,
            "auto_lock_minutes": settings.get("auto_lock_minutes", 15),
            "clipboard_clear_seconds": settings.get("clipboard_clear_seconds", 30),
            "default_password_length": settings.get("default_password_length", 20),
            "vault_path": str(self.storage.vault_path),
        }

    def initialize(self, master_password: str, overwrite: bool = False) -> dict:
        if self.is_initialized and not overwrite:
            raise FileExistsError("Vault already exists")
        if len(master_password) < 8:
            raise ValueError("Master password must be at least 8 characters long")

        self.lock(reason="reinitializing")
        data = _default_vault_data()
        plaintext = json.dumps(data, separators=(",", ":")).encode("utf-8")
        blob, dek, meta = encrypt_vault_bytes(plaintext, master_password, self.kdf_params)
        self.storage.write_blob_atomic(blob, create_backup=False)

        self._dek = dek
        self._envelope_meta = meta
        self._data = data
        self._rebuild_domain_index()
        self._locked_reason = ""
        self._failed_unlock_attempts = 0
        self.touch()
        return self.status()

    def unlock(self, master_password: str) -> dict:
        if not self.is_initialized:
            raise FileNotFoundError("Vault is not initialized yet")

        now = time.monotonic()
        if now < self._next_unlock_allowed:
            wait = round(self._next_unlock_allowed - now, 1)
            raise InvalidMasterPasswordError(
                f"Too many failed unlock attempts. Try again in {wait}s."
            )

        blob = self.storage.read_blob()
        try:
            plaintext, dek, meta = decrypt_vault_bytes(blob, master_password)
        except InvalidMasterPasswordError:
            self._failed_unlock_attempts += 1
            if self._failed_unlock_attempts >= 3:
                backoff = min(30.0, 2.0 ** (self._failed_unlock_attempts - 3))
                self._next_unlock_allowed = time.monotonic() + backoff
            raise

        try:
            data = json.loads(plaintext.decode("utf-8"))
        except Exception as exc:
            zero_bytes(dek)
            raise CorruptedVaultError("Decrypted vault JSON is malformed") from exc

        self.lock(reason="switching")
        self._dek = dek
        self._envelope_meta = meta
        self._data = data
        self._rebuild_domain_index()
        self._locked_reason = ""
        self._failed_unlock_attempts = 0
        self._next_unlock_allowed = 0.0
        self.touch()
        return self.status()

    def lock(self, reason: str = "manual") -> None:
        if self._dek is not None:
            zero_bytes(self._dek)
            self._dek = None
        if self._data is not None:
            self._data.clear()
            self._data = None
        self._domain_index.clear()
        self._envelope_meta = None
        self._last_activity = 0.0
        self._locked_reason = reason
        gc.collect()

    def _persist(self) -> None:
        if self._dek is None or self._data is None or self._envelope_meta is None:
            raise VaultLockedError("Vault is locked")
        self._data["updated_at"] = _utc_now()
        plaintext = json.dumps(self._data, separators=(",", ":")).encode("utf-8")
        blob = encrypt_with_session_key(plaintext, self._dek, self._envelope_meta)
        self.storage.write_blob_atomic(blob, create_backup=True)

    def change_master_password(self, current_password: str, new_password: str) -> dict:
        data = self._require_unlocked()
        if len(new_password) < 8:
            raise ValueError("New master password must be at least 8 characters long")

        # Verify current password against on-disk vault
        blob = self.storage.read_blob()
        _, verify_dek, _ = decrypt_vault_bytes(blob, current_password)
        zero_bytes(verify_dek)

        data["updated_at"] = _utc_now()
        plaintext = json.dumps(data, separators=(",", ":")).encode("utf-8")
        new_blob, new_dek, new_meta = encrypt_vault_bytes(
            plaintext, new_password, self.kdf_params
        )
        self.storage.write_blob_atomic(new_blob, create_backup=True)

        if self._dek is not None:
            zero_bytes(self._dek)
        self._dek = new_dek
        self._envelope_meta = new_meta
        self.touch()
        return self.status()

    def get_settings(self) -> dict:
        data = self._require_unlocked()
        return {
            **data.get("settings", {}),
            "never_save_origins": list(data.get("never_save_origins", [])),
        }

    def update_settings(self, updates: dict) -> dict:
        data = self._require_unlocked()
        settings = data.setdefault("settings", {})
        if "auto_lock_minutes" in updates:
            settings["auto_lock_minutes"] = max(1, min(240, int(updates["auto_lock_minutes"])))
        if "clipboard_clear_seconds" in updates:
            settings["clipboard_clear_seconds"] = max(
                5, min(300, int(updates["clipboard_clear_seconds"]))
            )
        if "default_password_length" in updates:
            settings["default_password_length"] = max(
                8, min(128, int(updates["default_password_length"]))
            )
        if "never_save_origins" in updates and isinstance(updates["never_save_origins"], list):
            cleaned = sorted(
                {normalize_origin(o) for o in updates["never_save_origins"] if normalize_origin(o)}
            )
            data["never_save_origins"] = cleaned
        self._persist()
        return self.get_settings()

    def add_never_save_origin(self, url_or_origin: str) -> list[str]:
        data = self._require_unlocked()
        origin = normalize_origin(url_or_origin)
        if not origin:
            return list(data.get("never_save_origins", []))
        origins = set(data.get("never_save_origins", []))
        origins.add(origin)
        data["never_save_origins"] = sorted(origins)
        self._persist()
        return data["never_save_origins"]

    def remove_never_save_origin(self, origin: str) -> list[str]:
        data = self._require_unlocked()
        norm = normalize_origin(origin) or origin
        data["never_save_origins"] = [
            o for o in data.get("never_save_origins", []) if o != norm
        ]
        self._persist()
        return data["never_save_origins"]

    def list_entries(self, query: str = "", include_secrets: bool = False) -> list[dict]:
        data = self._require_unlocked()
        q = query.strip().lower()
        results: list[dict] = []
        for entry in data.get("entries", []):
            if q:
                haystack = " ".join(
                    [
                        entry.get("title", ""),
                        entry.get("username", ""),
                        " ".join(entry.get("urls", [])),
                        " ".join(entry.get("tags", [])),
                        entry.get("notes", ""),
                    ]
                ).lower()
                if q not in haystack:
                    continue
            if include_secrets:
                results.append(dict(entry))
            else:
                results.append(self._summarize_entry(entry))
        results.sort(key=lambda e: (not e.get("favorite", False), e.get("title", "").lower()))
        return results

    @staticmethod
    def _summarize_entry(entry: dict, score: int = 0, http_downgrade: bool = False) -> dict:
        summary = {
            "id": entry["id"],
            "title": entry["title"],
            "urls": list(entry.get("urls", [])),
            "username": entry.get("username", ""),
            "has_totp": bool(entry.get("totp_secret")),
            "tags": list(entry.get("tags", [])),
            "favorite": bool(entry.get("favorite", False)),
            "updated_at": entry.get("updated_at", ""),
        }
        if score:
            summary["match_score"] = score
            summary["http_downgrade_warning"] = http_downgrade
        return summary

    def get_entry(self, entry_id: str) -> dict | None:
        data = self._require_unlocked()
        for entry in data.get("entries", []):
            if entry["id"] == entry_id:
                return dict(entry)
        return None

    def save_entry(self, payload: dict) -> dict:
        data = self._require_unlocked()
        entries = data.setdefault("entries", [])
        entry_id = payload.get("id")
        if entry_id:
            for idx, existing in enumerate(entries):
                if existing["id"] == entry_id:
                    updated = _normalize_entry(payload, existing=existing)
                    entries[idx] = updated
                    self._rebuild_domain_index()
                    self._persist()
                    return dict(updated)
        created = _normalize_entry(payload, existing=None)
        entries.append(created)
        self._rebuild_domain_index()
        self._persist()
        return dict(created)

    def save_entries_bulk(self, payloads: list[dict]) -> list[dict]:
        """Add multiple entries with a single atomic write and index rebuild."""
        data = self._require_unlocked()
        if not payloads:
            return []
        entries = data.setdefault("entries", [])
        created_list: list[dict] = []
        for payload in payloads:
            created = _normalize_entry(payload, existing=None)
            entries.append(created)
            created_list.append(dict(created))
        self._rebuild_domain_index()
        self._persist()
        return created_list

    def delete_entry(self, entry_id: str) -> bool:
        data = self._require_unlocked()
        entries = data.get("entries", [])
        before = len(entries)
        data["entries"] = [e for e in entries if e["id"] != entry_id]
        if len(data["entries"]) == before:
            return False
        self._rebuild_domain_index()
        self._persist()
        return True

    def match_entries_for_url(self, page_url: str, include_secrets: bool = False) -> list[dict]:
        """Return entries matching page_url ordered by match score (O(1) domain index lookup)."""
        self._require_unlocked()
        parsed_page = parse_url(page_url)
        if not parsed_page or parsed_page.scheme not in {"http", "https"}:
            return []

        reg = get_registrable_domain(parsed_page.host)
        candidates = self._domain_index.get(reg, [])
        scored: list[tuple[int, bool, dict]] = []
        for entry in candidates:
            best_score = 0
            best_downgrade = False
            for url in entry.get("urls", []):
                score, downgrade = match_url_score(url, page_url)
                if score > best_score:
                    best_score = score
                    best_downgrade = downgrade
            if best_score > 0:
                scored.append((best_score, best_downgrade, entry))

        scored.sort(
            key=lambda item: (
                -item[0],
                not item[2].get("favorite", False),
                item[2].get("title", "").lower(),
            )
        )
        results = []
        for score, downgrade, entry in scored:
            if include_secrets:
                item = dict(entry)
                item["match_score"] = score
                item["http_downgrade_warning"] = downgrade
                results.append(item)
            else:
                results.append(self._summarize_entry(entry, score=score, http_downgrade=downgrade))
        return results

    def get_credential_for_origin(self, entry_id: str, frame_url: str) -> dict | None:
        """Verify entry_id genuinely matches frame_url before releasing credentials."""
        entry = self.get_entry(entry_id)
        if entry is None:
            return None
        best_score = 0
        best_downgrade = False
        for url in entry.get("urls", []):
            score, downgrade = match_url_score(url, frame_url)
            if score > best_score:
                best_score = score
                best_downgrade = downgrade
        if best_score == 0:
            return None
        return {
            "id": entry["id"],
            "title": entry["title"],
            "username": entry["username"],
            "password": entry["password"],
            "totp_secret": entry.get("totp_secret", ""),
            "http_downgrade_warning": best_downgrade,
        }

    def check_save_candidate(self, page_url: str, username: str, password: str) -> dict:
        """Decide whether a submitted login should prompt Save, Update, or Ignore."""
        data = self._require_unlocked()
        if not password:
            return {"action": "ignore"}
        origin = normalize_origin(page_url)
        if not origin:
            return {"action": "ignore"}
        if origin in data.get("never_save_origins", []):
            return {"action": "ignore", "reason": "never_save"}

        matches = self.match_entries_for_url(page_url, include_secrets=True)
        norm_user = username.strip().lower()
        for m in matches:
            existing_user = m.get("username", "").strip().lower()
            if existing_user == norm_user:
                if m.get("password") == password:
                    return {"action": "ignore", "reason": "already_saved"}
                return {
                    "action": "update",
                    "existing_id": m["id"],
                    "title": m["title"],
                    "origin": origin,
                    "username": username or m.get("username", ""),
                }

        parsed = parse_url(page_url)
        title = parsed.host if parsed else origin
        return {
            "action": "save",
            "title": title,
            "origin": origin,
            "username": username,
        }

    def export_encrypted_blob(self) -> bytes:
        self._require_unlocked()
        return self.storage.read_blob()

    def restore_encrypted_blob(self, blob: bytes, backup_master_password: str) -> dict:
        """Verify and restore an encrypted .lvault backup file."""
        plaintext, dek, meta = decrypt_vault_bytes(blob, backup_master_password)
        try:
            data = json.loads(plaintext.decode("utf-8"))
            if not isinstance(data, dict) or "entries" not in data:
                raise CorruptedVaultError("Backup file is not a valid LocalVault archive")
        except Exception as exc:
            zero_bytes(dek)
            if isinstance(exc, CorruptedVaultError):
                raise
            raise CorruptedVaultError("Backup JSON is malformed") from exc

        self.storage.write_blob_atomic(blob, create_backup=True)
        self.lock(reason="restoring")
        self._dek = dek
        self._envelope_meta = meta
        self._data = data
        self._rebuild_domain_index()
        self._locked_reason = ""
        self.touch()
        return self.status()
