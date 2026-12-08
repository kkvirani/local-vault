"""CSPRNG password and diceware passphrase generator + entropy estimator."""

from __future__ import annotations

import math
import secrets
import string

from .wordlist import WORDLIST

_AMBIGUOUS = set("O0Il1|`'\"")
_SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/"


def _csprng_shuffle(items: list[str]) -> None:
    """In-place Fisher-Yates shuffle using OS CSPRNG."""
    for i in range(len(items) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        items[i], items[j] = items[j], items[i]


def generate_password(
    length: int = 20,
    upper: bool = True,
    lower: bool = True,
    digits: bool = True,
    symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    """Generate a cryptographically random password guaranteeing enabled classes."""
    length = max(8, min(128, int(length)))
    pools: list[str] = []

    def _clean(chars: str) -> str:
        if not exclude_ambiguous:
            return chars
        return "".join(c for c in chars if c not in _AMBIGUOUS)

    if upper:
        pools.append(_clean(string.ascii_uppercase))
    if lower:
        pools.append(_clean(string.ascii_lowercase))
    if digits:
        pools.append(_clean(string.digits))
    if symbols:
        pools.append(_clean(_SYMBOLS))

    pools = [p for p in pools if p]
    if not pools:
        pools = [_clean(string.ascii_letters), _clean(string.digits)]

    combined = "".join(pools)
    chars: list[str] = [secrets.choice(pool) for pool in pools[:length]]
    while len(chars) < length:
        chars.append(secrets.choice(combined))

    _csprng_shuffle(chars)
    return "".join(chars)


def generate_passphrase(
    words: int = 5,
    separator: str = "-",
    capitalize: bool = True,
    include_number: bool = True,
) -> str:
    """Generate an offline diceware passphrase using OS CSPRNG."""
    count = max(4, min(10, int(words)))
    sep = separator if isinstance(separator, str) else "-"
    chosen = [secrets.choice(WORDLIST) for _ in range(count)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    if include_number:
        idx = secrets.randbelow(count)
        chosen[idx] = f"{chosen[idx]}{secrets.randbelow(90) + 10}"
    return sep.join(chosen)


def estimate_entropy_bits(password: str) -> float:
    """Estimate password entropy in bits based on character pool & length."""
    if not password:
        return 0.0
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += 32
    if pool <= 1:
        return 0.0
    # Adjust slightly for repeated characters to avoid overestimating "aaaaaaaaaa"
    unique_ratio = len(set(password)) / len(password)
    raw = len(password) * math.log2(pool)
    if unique_ratio < 0.4 and len(password) >= 6:
        raw *= max(0.35, unique_ratio * 2)
    return round(raw, 1)


def strength_label(bits: float) -> str:
    if bits < 40:
        return "Weak"
    if bits < 60:
        return "Fair"
    if bits < 80:
        return "Strong"
    return "Very Strong"
