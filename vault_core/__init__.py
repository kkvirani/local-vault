"""LocalVault core offline library — zero network dependencies."""

from .crypto import (
    CorruptedVaultError,
    InvalidMasterPasswordError,
    KdfParams,
    VaultCryptoError,
    decrypt_vault_bytes,
    encrypt_vault_bytes,
    encrypt_with_session_key,
    harden_process_memory,
    zero_bytes,
)
from .domain import (
    ParsedUrl,
    get_registrable_domain,
    is_supported_web_url,
    match_url_score,
    normalize_origin,
    parse_url,
)
from .generator import (
    estimate_entropy_bits,
    generate_passphrase,
    generate_password,
    strength_label,
)
from .importer import (
    detect_csv_format,
    import_bitwarden_csv,
    import_chrome_csv,
    import_csv_auto,
)
from .totp import TotpError, generate_totp, parse_totp_input
from .vault import (
    DEFAULT_VAULT_DIR,
    DEFAULT_VAULT_PATH,
    VaultLockedError,
    VaultSession,
    VaultStorage,
)

__all__ = [
    "CorruptedVaultError",
    "DEFAULT_VAULT_DIR",
    "DEFAULT_VAULT_PATH",
    "InvalidMasterPasswordError",
    "KdfParams",
    "ParsedUrl",
    "TotpError",
    "VaultCryptoError",
    "VaultLockedError",
    "VaultSession",
    "VaultStorage",
    "decrypt_vault_bytes",
    "detect_csv_format",
    "encrypt_vault_bytes",
    "encrypt_with_session_key",
    "estimate_entropy_bits",
    "generate_passphrase",
    "generate_password",
    "generate_totp",
    "get_registrable_domain",
    "harden_process_memory",
    "import_bitwarden_csv",
    "import_chrome_csv",
    "import_csv_auto",
    "is_supported_web_url",
    "match_url_score",
    "normalize_origin",
    "parse_totp_input",
    "parse_url",
    "strength_label",
    "zero_bytes",
]
