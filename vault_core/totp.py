"""Offline RFC 6238 TOTP generator and otpauth:// URI parser (zero network imports)."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import re
import struct
import time


class TotpError(ValueError):
    """Raised when a TOTP secret or otpauth URI is invalid."""


@dataclass(frozen=True)
class TotpConfig:
    secret_bytes: bytes
    digits: int = 6
    period: int = 30
    algorithm: str = "SHA1"


_SUPPORTED_ALGOS = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}


def _percent_decode(text: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        return bytes.fromhex(match.group(1)).decode("utf-8", errors="replace")

    return re.sub(r"%([0-9a-fA-F]{2})", _repl, text.replace("+", " "))


def _decode_base32(secret: str) -> bytes:
    cleaned = re.sub(r"[\s\-]+", "", secret).upper()
    if not cleaned:
        raise TotpError("TOTP secret is empty")
    pad = (-len(cleaned)) % 8
    padded = cleaned + ("=" * pad)
    try:
        return base64.b32decode(padded.encode("ascii"), casefold=True)
    except Exception as exc:
        raise TotpError("Invalid Base32 TOTP secret") from exc


def parse_totp_input(raw: str) -> TotpConfig:
    """Parse either a raw Base32 secret or an otpauth://totp/... URI."""
    if not isinstance(raw, str) or not raw.strip():
        raise TotpError("Empty TOTP configuration")

    text = raw.strip()
    if text.lower().startswith("otpauth://"):
        # Format: otpauth://totp/<label>?secret=...&digits=6&period=30&algorithm=SHA1
        rest = text[len("otpauth://") :]
        if "?" not in rest:
            raise TotpError("otpauth URI missing query parameters")
        head, query = rest.split("?", 1)
        otp_type = head.split("/", 1)[0].lower()
        if otp_type != "totp":
            raise TotpError(f"Unsupported otpauth type: {otp_type}")

        params: dict[str, str] = {}
        for part in query.split("&"):
            if not part or "=" not in part:
                continue
            k, v = part.split("=", 1)
            params[_percent_decode(k).lower()] = _percent_decode(v)

        secret = params.get("secret", "")
        algo = params.get("algorithm", "SHA1").upper()
        if algo not in _SUPPORTED_ALGOS:
            raise TotpError(f"Unsupported TOTP algorithm: {algo}")
        try:
            digits = int(params.get("digits", "6"))
            period = int(params.get("period", "30"))
        except ValueError as exc:
            raise TotpError("Invalid digits or period in otpauth URI") from exc

        if digits not in (6, 7, 8):
            raise TotpError("TOTP digits must be 6, 7, or 8")
        if period < 5 or period > 300:
            raise TotpError("TOTP period must be between 5 and 300 seconds")

        return TotpConfig(
            secret_bytes=_decode_base32(secret),
            digits=digits,
            period=period,
            algorithm=algo,
        )

    return TotpConfig(secret_bytes=_decode_base32(text))


def generate_totp(secret_or_uri: str, now: float | None = None) -> dict[str, int | str]:
    """Generate the current RFC 6238 TOTP code and remaining validity seconds."""
    cfg = parse_totp_input(secret_or_uri)
    timestamp = time.time() if now is None else float(now)
    counter = int(timestamp // cfg.period)
    remaining = cfg.period - (int(timestamp) % cfg.period)

    msg = struct.pack(">Q", counter)
    digest_mod = _SUPPORTED_ALGOS[cfg.algorithm]
    digest = hmac.new(cfg.secret_bytes, msg, digest_mod).digest()

    offset = digest[-1] & 0x0F
    binary = (
        ((digest[offset] & 0x7F) << 24)
        | ((digest[offset + 1] & 0xFF) << 16)
        | ((digest[offset + 2] & 0xFF) << 8)
        | (digest[offset + 3] & 0xFF)
    )
    code = str(binary % (10 ** cfg.digits)).zfill(cfg.digits)
    return {
        "code": code,
        "remaining_seconds": remaining,
        "period": cfg.period,
        "digits": cfg.digits,
    }
