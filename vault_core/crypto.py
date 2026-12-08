"""Cryptographic primitives for LocalVault.

Uses scrypt (N=2^17, r=8, p=1 -> 128 MiB RAM) for Key Encryption Key (KEK)
derivation and AES-256-GCM envelope encryption (KEK wraps random 256-bit DEK;
DEK encrypts vault JSON payload with full header AAD authentication).
"""

from __future__ import annotations

import base64
import ctypes
from dataclasses import dataclass
import hashlib
import json
import os
import resource
import struct
import sys
import zlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"LVLTENC\x01"
FORMAT_VERSION = 1
SALT_LEN = 32
DEK_LEN = 32
NONCE_LEN = 12
MAX_HEADER_LEN = 16 * 1024  # 16 KiB safety bound


class VaultCryptoError(Exception):
    """Base error for vault cryptographic failures."""


class InvalidMasterPasswordError(VaultCryptoError):
    """Raised when the master password fails to unwrap the vault DEK."""


class CorruptedVaultError(VaultCryptoError):
    """Raised when the vault file format, header, or ciphertext is invalid/tampered."""


@dataclass(frozen=True)
class KdfParams:
    n: int = 131072  # 2^17 -> 128 MiB RAM with r=8
    r: int = 8
    p: int = 1
    dklen: int = 32

    def to_dict(self) -> dict[str, int]:
        return {"n": self.n, "r": self.r, "p": self.p, "dklen": self.dklen}

    @classmethod
    def from_dict(cls, data: dict) -> "KdfParams":
        try:
            n = int(data["n"])
            r = int(data["r"])
            p = int(data["p"])
            dklen = int(data.get("dklen", 32))
        except (KeyError, TypeError, ValueError) as exc:
            raise CorruptedVaultError("Invalid KDF parameters in header") from exc
        if n < 1024 or (n & (n - 1)) != 0 or r < 1 or p < 1 or dklen != 32:
            raise CorruptedVaultError("Unsafe or invalid scrypt parameters")
        return cls(n=n, r=r, p=p, dklen=dklen)


def zero_bytes(buf: bytearray | None) -> None:
    """Best-effort in-place overwrite of a mutable bytearray buffer with zeros."""
    if not isinstance(buf, bytearray) or len(buf) == 0:
        return
    c_buf = (ctypes.c_char * len(buf)).from_buffer(buf)
    ctypes.memset(ctypes.addressof(c_buf), 0, len(buf))


def harden_process_memory() -> bool:
    """Harden Linux process memory against core dumps and non-root ptrace inspection.

    Sets RLIMIT_CORE=0 and calls prctl(PR_SET_DUMPABLE, 0). Returns True if applied.
    """
    applied = False
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        applied = True
    except (OSError, ValueError):
        pass

    if sys.platform.startswith("linux"):
        try:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            PR_SET_DUMPABLE = 4
            if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0:
                applied = True
        except OSError:
            pass
    return applied


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise CorruptedVaultError("Invalid base64 field in vault header") from exc


def _kek_aad(kdf_params: KdfParams, salt: bytes) -> bytes:
    meta = json.dumps(
        {
            "version": FORMAT_VERSION,
            "kdf": "scrypt",
            "kdf_params": kdf_params.to_dict(),
            "salt_b64": _b64e(salt),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return MAGIC + meta


def derive_kek(
    master_password: str,
    salt: bytes,
    params: KdfParams | None = None,
) -> bytearray:
    """Derive a 256-bit Key Encryption Key from the master password using scrypt."""
    if not isinstance(master_password, str) or not master_password:
        raise InvalidMasterPasswordError("Master password cannot be empty")
    if len(salt) != SALT_LEN:
        raise CorruptedVaultError("Invalid salt length")
    kdf = params or KdfParams()
    # Required memory is ~128 * N * r bytes; add headroom for OpenSSL overhead.
    maxmem = max(256 * 1024 * 1024, 128 * kdf.n * kdf.r + 32 * 1024 * 1024)
    pw_bytes = bytearray(master_password.encode("utf-8"))
    try:
        derived = hashlib.scrypt(
            bytes(pw_bytes),
            salt=salt,
            n=kdf.n,
            r=kdf.r,
            p=kdf.p,
            maxmem=maxmem,
            dklen=kdf.dklen,
        )
        return bytearray(derived)
    finally:
        zero_bytes(pw_bytes)


def _pack_vault(
    plaintext: bytes,
    dek: bytearray,
    envelope_meta: dict,
) -> bytes:
    """Encrypt plaintext with DEK and bind the full header as AES-GCM AAD."""
    vault_nonce = os.urandom(NONCE_LEN)
    compressed = zlib.compress(plaintext, level=6)

    header = {
        "version": FORMAT_VERSION,
        "kdf": "scrypt",
        "kdf_params": envelope_meta["kdf_params"],
        "salt_b64": envelope_meta["salt_b64"],
        "kek_nonce_b64": envelope_meta["kek_nonce_b64"],
        "wrapped_dek_b64": envelope_meta["wrapped_dek_b64"],
        "vault_nonce_b64": _b64e(vault_nonce),
        "compression": "zlib",
    }
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    prefix = MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes

    aesgcm = AESGCM(bytes(dek))
    ciphertext = aesgcm.encrypt(vault_nonce, compressed, prefix)
    return prefix + ciphertext


def encrypt_vault_bytes(
    plaintext: bytes,
    master_password: str,
    kdf_params: KdfParams | None = None,
) -> tuple[bytes, bytearray, dict]:
    """Create a fresh envelope-encrypted vault blob from plaintext and master password.

    Returns (encrypted_blob, dek_bytearray, envelope_meta).
    The master password is NOT retained; subsequent saves only need dek + envelope_meta.
    """
    params = kdf_params or KdfParams()
    salt = os.urandom(SALT_LEN)
    kek_nonce = os.urandom(NONCE_LEN)
    dek = bytearray(os.urandom(DEK_LEN))

    kek = derive_kek(master_password, salt, params)
    try:
        wrapped_dek = AESGCM(bytes(kek)).encrypt(
            kek_nonce,
            bytes(dek),
            _kek_aad(params, salt),
        )
    finally:
        zero_bytes(kek)

    envelope_meta = {
        "kdf_params": params.to_dict(),
        "salt_b64": _b64e(salt),
        "kek_nonce_b64": _b64e(kek_nonce),
        "wrapped_dek_b64": _b64e(wrapped_dek),
    }
    blob = _pack_vault(plaintext, dek, envelope_meta)
    return blob, dek, envelope_meta


def encrypt_with_session_key(
    plaintext: bytes,
    dek: bytearray,
    envelope_meta: dict,
) -> bytes:
    """Re-encrypt updated vault plaintext using the active in-memory DEK + fresh nonce.

    Avoids keeping the master password in RAM after unlock.
    """
    if not isinstance(dek, bytearray) or len(dek) != DEK_LEN:
        raise VaultCryptoError("Invalid session DEK")
    return _pack_vault(plaintext, dek, envelope_meta)


def decrypt_vault_bytes(
    blob: bytes,
    master_password: str,
) -> tuple[bytes, bytearray, dict]:
    """Verify and decrypt a vault blob using the master password.

    Returns (plaintext_bytes, dek_bytearray, envelope_meta).
    """
    min_len = len(MAGIC) + 4 + 16
    if not isinstance(blob, (bytes, bytearray)) or len(blob) < min_len:
        raise CorruptedVaultError("Vault file is truncated or invalid")
    if blob[: len(MAGIC)] != MAGIC:
        raise CorruptedVaultError("Vault file header magic mismatch")

    header_len = struct.unpack(">I", blob[len(MAGIC) : len(MAGIC) + 4])[0]
    header_start = len(MAGIC) + 4
    header_end = header_start + header_len
    if header_len == 0 or header_len > MAX_HEADER_LEN or header_end >= len(blob):
        raise CorruptedVaultError("Invalid vault header length")

    prefix = bytes(blob[:header_end])
    ciphertext = bytes(blob[header_end:])

    try:
        header = json.loads(blob[header_start:header_end].decode("utf-8"))
    except Exception as exc:
        raise CorruptedVaultError("Vault header JSON is corrupted") from exc

    if header.get("version") != FORMAT_VERSION or header.get("kdf") != "scrypt":
        raise CorruptedVaultError("Unsupported vault format version or KDF")

    params = KdfParams.from_dict(header.get("kdf_params", {}))
    salt = _b64d(header.get("salt_b64", ""))
    kek_nonce = _b64d(header.get("kek_nonce_b64", ""))
    wrapped_dek = _b64d(header.get("wrapped_dek_b64", ""))
    vault_nonce = _b64d(header.get("vault_nonce_b64", ""))

    if len(salt) != SALT_LEN or len(kek_nonce) != NONCE_LEN or len(vault_nonce) != NONCE_LEN:
        raise CorruptedVaultError("Invalid nonce or salt length in vault header")

    kek = derive_kek(master_password, salt, params)
    try:
        try:
            raw_dek = AESGCM(bytes(kek)).decrypt(
                kek_nonce,
                wrapped_dek,
                _kek_aad(params, salt),
            )
        except InvalidTag as exc:
            raise InvalidMasterPasswordError("Incorrect master password or tampered header") from exc
    finally:
        zero_bytes(kek)

    dek = bytearray(raw_dek)
    if len(dek) != DEK_LEN:
        zero_bytes(dek)
        raise CorruptedVaultError("Unwrapped DEK has invalid length")

    try:
        raw_payload = AESGCM(bytes(dek)).decrypt(vault_nonce, ciphertext, prefix)
    except InvalidTag as exc:
        zero_bytes(dek)
        raise CorruptedVaultError("Vault payload authentication failed (tampered or corrupted)") from exc

    compression = header.get("compression", "none")
    try:
        if compression == "zlib":
            plaintext = zlib.decompress(raw_payload)
        elif compression == "none":
            plaintext = raw_payload
        else:
            raise CorruptedVaultError(f"Unsupported compression: {compression}")
    except zlib.error as exc:
        zero_bytes(dek)
        raise CorruptedVaultError("Failed to decompress decrypted vault payload") from exc

    envelope_meta = {
        "kdf_params": params.to_dict(),
        "salt_b64": header["salt_b64"],
        "kek_nonce_b64": header["kek_nonce_b64"],
        "wrapped_dek_b64": header["wrapped_dek_b64"],
    }
    return plaintext, dek, envelope_meta
