# LocalVault — Offline Linux Password Manager & Chrome Extension

## Goal Description

Build **LocalVault**, a 100% offline, locally stored password manager for Linux paired with a Manifest V3 Google Chrome extension and a companion Linux CLI, located at `~/repos/local-vault`.

Core guarantees:
- **Zero internet / zero network exposure**: No external dependencies to download, no HTTP/localhost servers, no open ports, strict extension Content Security Policy (`connect-src 'none'`), and automated static security checks ensuring zero network APIs exist anywhere in the codebase.
- **Strong single-master-password cryptography**: Vault encrypted at rest using **scrypt** (`N=2^17`, `r=8`, `p=1`, 128 MiB RAM) key derivation and **AES-256-GCM** envelope encryption (KEK wraps random 256-bit DEK; DEK encrypts vault JSON with full header AAD binding).
- **Local encrypted storage**: Single vault file at `~/.local/share/local-vault/vault.enc` (`chmod 0600` inside `0700` directory), atomically written with rolling encrypted backups. Survives Chrome profile resets and extension reloads.
- **Broad automatic website compatibility**: Detects standard `<form>` logins, React/Vue/Angular SPAs without `<form>`, multi-step logins (username first, password second), dynamically injected modals (`MutationObserver`), Shadow DOM inputs, signup/change-password forms, and OTP fields — with explicit user-triggered autofill via closed Shadow DOM inline icon, popup, or keyboard shortcut.
- **Full v1 feature set**: Secure password & diceware passphrase generator, save/update credential banner, inactivity auto-lock + 30s clipboard auto-clear, offline TOTP (RFC 6238) 2FA codes, Chrome & Bitwarden CSV import, encrypted vault backup/restore, and Linux CLI.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Chrome["Google Chrome (100% Offline, connect-src 'none')"]
        CS["Content Scripts\n(Form Detector + Closed Shadow DOM UI)"]
        POP["Extension Popup\n(Unlock, Vault, TOTP, Generator, Settings)"]
        OFF["Offscreen Document\n(Clipboard Auto-Clear)"]
        SW["MV3 Service Worker\n(Origin Matcher, Timers, Save Flow)"]
        CS <-->|chrome.runtime| SW
        POP <-->|chrome.runtime| SW
        SW <-->|chrome.offscreen| OFF
    end

    subgraph Linux["Local Linux Machine (~/)"]
        NM["Native Messaging Host\n(Python 3.12, stdin/stdout pipe only,\nDEK & Vault in RAM while unlocked)"]
        CLI["Linux CLI\n(~/.local/bin/local-vault)"]
        CORE["vault_core\n(scrypt + AES-256-GCM + TOTP + Import)"]
        FILE[("~/.local/share/local-vault/\nvault.enc (0600)\n+ backups/")]
    end

    SW <==>|Chrome Native Messaging\n4-byte length + JSON over pipes| NM
    NM --> CORE
    CLI --> CORE
    CORE <-->|Atomic temp+fsync+replace| FILE
```

---

## User Review Required

> [!IMPORTANT]
> **Master Password Cannot Be Recovered**: By design, your master password is never stored anywhere (not in plaintext, not hashed on disk, not in Chrome storage). If you forget the master password, the encrypted vault **cannot** be decrypted. Always keep a memorized strong master password and periodic encrypted backups (`~/.local/share/local-vault/backups/` or manual `.lvault` exports).

> [!IMPORTANT]
> **Deterministic Local Extension ID for Native Messaging**: Chrome Native Messaging requires the host manifest (`~/.config/google-chrome/NativeMessagingHosts/com.localvault.host.json`) to allowlist your exact Chrome extension ID. During setup (`scripts/install.sh`), we will generate a local RSA keypair offline via `openssl` and embed only the public `"key"` in `extension/manifest.json` so loading the unpacked extension produces a fixed, predictable extension ID on your machine without manual copy-paste (with an `--extension-id <ID>` override option if preferred).

> [!NOTE]
> **Zero Third-Party Downloads Required**: Everything uses tools already installed on your machine — Python 3.12 + `cryptography 41.0.7` (OpenSSL AES-256-GCM) + `hashlib.scrypt`, vanilla ES modules for the Chrome extension, and built-in `unittest` + Node 18 `node --test` for automated testing. No `pip install` or `npm install` is needed.

---

## Cryptographic & Storage Design

### Vault Binary Format (`vault.enc`, Version 1)

```text
+-----------------------------------------------------------------------+
| HEADER (Authenticated via AAD in both AES-256-GCM operations)         |
|  - magic:            8 bytes  ("LVLTENC\x01")                         |
|  - header_len:       4 bytes  (uint32 big-endian)                     |
|  - header_json:      UTF-8 JSON containing:                           |
|      {                                                                |
|        "version": 1,                                                  |
|        "kdf": "scrypt",                                               |
|        "kdf_params": {"n": 131072, "r": 8, "p": 1, "dklen": 32},      |
|        "salt_b64": "<32 random bytes>",                               |
|        "kek_nonce_b64": "<12 random bytes>",                          |
|        "wrapped_dek_b64": "<32-byte DEK + 16-byte GCM tag>",          |
|        "vault_nonce_b64": "<12 random bytes>"                         |
|      }                                                                |
+-----------------------------------------------------------------------+
| CIPHERTEXT                                                            |
|  - AES-256-GCM(key=DEK, nonce=vault_nonce, aad=header_aad,            |
|                plaintext=zlib_or_utf8_vault_json) || 16-byte GCM tag  |
+-----------------------------------------------------------------------+
```

Key security properties:
1. **Envelope Encryption**: `KEK = scrypt(master_password, salt, N=2^17, r=8, p=1, dklen=32)` (~128 MiB memory hardness). `KEK` wraps a random 32-byte `DEK` using AES-256-GCM (`AAD = magic || kdf_metadata`). `DEK` encrypts the vault payload using AES-256-GCM (`AAD = magic || header_len || header_json`).
2. **Tamper-Proof**: Modifying any byte of the KDF parameters, salt, wrapped DEK, nonce, or ciphertext immediately fails GCM authentication (`InvalidTag`).
3. **Fresh Nonces Always**: Every save generates a brand-new 12-byte random `vault_nonce`; changing the master password generates a new 32-byte salt, new `kek_nonce`, and re-wraps the DEK (plus fresh `vault_nonce`).
4. **Memory Zeroization**: On lock or exit, `bytearray` key buffers (`kek`, `dek`) are overwritten with zeros via `ctypes.memset` before releasing references and invoking `gc.collect()`.
5. **Atomic Writes & Rolling Backups**: Writes go to `.vault.enc.<pid>.tmp` (`0600`), `fsync()` file, `os.replace()` into `vault.enc`, `fsync()` directory. Prior version is copied to `~/.local/share/local-vault/backups/` (keeping latest 5, `0600`).

---

## Proposed Changes

All new files will be created under `~/repos/local-vault/`.

---

### Component 1: Core Cryptographic Vault Library (`vault_core/`)

#### [NEW] `vault_core/__init__.py`
Exports public vault, crypto, TOTP, generator, and importer interfaces.

#### [NEW] `vault_core/crypto.py`
- `derive_kek(master_password: str, salt: bytes, params: KdfParams) -> bytearray` using `hashlib.scrypt(..., maxmem=256 * 1024 * 1024)`.
- `encrypt_vault_bytes(plaintext: bytes, master_password: str, existing_dek: bytearray | None = None) -> tuple[bytes, bytearray]`
- `decrypt_vault_bytes(blob: bytes, master_password: str) -> tuple[bytes, bytearray, dict]`
- `rewrap_with_new_password(plaintext: bytes, new_master_password: str) -> tuple[bytes, bytearray]`
- `zero_bytes(buf: bytearray)` using `ctypes.memset` to wipe key material on lock/error.
- Custom exceptions: `VaultCryptoError`, `InvalidMasterPasswordError`, `CorruptedVaultError`.

#### [NEW] `vault_core/vault.py`
- Vault JSON schema (`v1`):
  ```json
  {
    "schema_version": 1,
    "created_at": "ISO-8601",
    "updated_at": "ISO-8601",
    "settings": {
      "auto_lock_minutes": 15,
      "clipboard_clear_seconds": 30,
      "default_password_length": 20
    },
    "never_save_origins": [],
    "entries": [
      {
        "id": "uuid4",
        "title": "GitHub",
        "urls": ["https://github.com/login"],
        "username": "alice",
        "password": "...",
        "totp_secret": "",
        "notes": "",
        "tags": [],
        "favorite": false,
        "password_history": [],
        "created_at": "ISO-8601",
        "updated_at": "ISO-8601"
      }
    ]
  }
  ```
- `VaultStorage` class managing `~/.local/share/local-vault/vault.enc` (configurable path for tests/backups), directory/file permission enforcement (`0700` / `0600`), atomic writes, and rolling backups.
- `VaultSession` class holding decrypted state strictly in memory while unlocked, enforcing inactivity auto-lock (`last_activity` monotonic clock), CRUD operations, password history tracking (last 5 previous passwords on change), search, and domain matching (`match_entries_for_url(url)`).
- Offline **eTLD+1 & origin matcher**:
  - Exact origin match (highest score) > same registrable domain/eTLD+1 (`accounts.google.com` <-> `google.com`) > port/localhost exact match.
  - Bundled offline multi-label public suffix table (`.co.uk`, `.com.au`, `.co.jp`, `.co.in`, `.org.uk`, `.gov.uk`, `.com.br`, etc.).
  - Strict anti-phishing rules: rejects `evil-google.com`, `google.com.evil.net`, non-http(s) schemes (`javascript:`, `data:`), and flags HTTPS-saved -> HTTP-page downgrades (`http_downgrade_warning: true`).

#### [NEW] `vault_core/totp.py`
- Pure-stdlib RFC 6238 TOTP implementation (`hmac` + `hashlib` supporting SHA1, SHA256, SHA512, 6 or 8 digits, configurable period default 30s).
- `parse_totp_input(raw: str)` accepting either raw Base32 secret (ignoring spaces/hyphens/case) or full `otpauth://totp/...` URI.
- `generate_totp(secret_or_uri: str, now: float | None = None) -> dict` returning `{code, remaining_seconds, period}`.

#### [NEW] `vault_core/wordlist.py` & `vault_core/generator.py`
- Offline bundled diceware wordlist (~1,296 EFF short words) — zero network calls.
- `generate_password(length=20, upper=True, lower=True, digits=True, symbols=True, exclude_ambiguous=False)` using `secrets.choice` with guaranteed character class coverage and CSPRNG Fisher-Yates shuffle.
- `generate_passphrase(words=5, separator="-", capitalize=True, include_number=True)`.
- `estimate_entropy_bits(password: str)` for UI strength meter.

#### [NEW] `vault_core/importer.py`
- `import_chrome_csv(csv_text: str)` (`name,url,username,password,note`).
- `import_bitwarden_csv(csv_text: str)` (`folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp`, filtering `type == "login"`).
- Auto-detector `import_csv_auto(csv_text: str)` with deduplication by `(normalized_domain, username, password)` and summary report (`added`, `updated`, `skipped`, `errors`).
- `export_encrypted_backup(dest_path)` and `restore_encrypted_backup(src_path, backup_master_password)` with verification before replacing the active vault.

---

### Component 2: Chrome Native Messaging Host (`native_host/`)

#### [NEW] `native_host/host.py`
- Executable Python 3 script (`#!/usr/bin/env python3`) communicating exclusively over `sys.stdin.buffer` / `sys.stdout.buffer` using Chrome's 4-byte native-endian length prefix + UTF-8 JSON framing.
- Maintains a single in-memory `VaultSession` for the lifetime of the port.
- Automatically wipes memory and locks on:
  - Explicit `lock` command
  - Inactivity exceeding `settings.auto_lock_minutes` (checked on every request & heartbeat)
  - Stdin EOF (Chrome exit / extension reload / service worker termination)
- Strict action allowlist:
  - `ping` / `status` -> `{initialized, locked, entry_count, auto_lock_minutes, clipboard_clear_seconds, locked_reason}`
  - `init` -> initializes new encrypted vault with master password (rejects if vault already exists unless explicitly confirmed)
  - `unlock` -> decrypts vault into RAM; enforces progressive failed-attempt delay (anti-brute-force)
  - `lock` -> zeros key buffers & clears RAM immediately
  - `match_origin` -> returns **metadata-only** summaries (`id, title, username, has_totp, http_downgrade_warning`) for badge/dropdown display — **does NOT expose passwords until explicitly requested!**
  - `get_credential_for_fill` -> given `(entry_id, frame_origin)`, re-verifies that `entry_id` genuinely matches `frame_origin` before returning `{username, password, totp_code}` (prevents compromised/misrouted content scripts from reading unrelated entries!)
  - `list_entries`, `get_entry`, `save_entry`, `delete_entry`, `check_save_candidate`, `add_never_save_origin`
  - `get_totp` -> computes live TOTP code + remaining seconds
  - `generate_password` -> CSPRNG password/passphrase from Python `secrets`
  - `import_csv`, `export_backup_bytes`, `restore_backup_bytes`, `change_master_password`, `update_settings`
- Zero logging of secrets; optional non-sensitive error diagnostics to stderr only.

---

### Component 3: Linux Companion CLI (`cli/`)

#### [NEW] `cli/local_vault_cli.py`
- Executable CLI installed to `~/.local/bin/local-vault` via `scripts/install.sh`.
- Subcommands: `init`, `list`, `search <query>`, `get <id-or-query> [--copy] [--show-password]`, `add`, `delete <id>`, `totp <id-or-query>`, `generate [--passphrase]`, `import-csv <file>`, `backup <dest>`, `restore <src>`, `change-password`, `verify`.
- Uses `getpass.getpass()` for hidden master password entry; if `wl-copy` / `xclip` / `xsel` is available and `--copy` is used, spawns a detached short-lived clearer that wipes the clipboard after 30s (only if clipboard still holds the copied secret).

---

### Component 4: Google Chrome Extension (`extension/`)

#### [NEW] `extension/manifest.json`
- `manifest_version: 3`
- Strict CSP:
  ```json
  "content_security_policy": {
    "extension_pages": "default-src 'self'; connect-src 'none'; img-src 'self' data:; style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none';"
  }
  ```
- Permissions: `nativeMessaging`, `storage`, `alarms`, `activeTab`, `tabs`, `clipboardWrite`, `offscreen`.
- Commands:
  - `autofill-active` (`Alt+Shift+L`): trigger autofill dropdown / fill top match on active tab.
  - `_execute_action` (`Alt+Shift+P`): open extension popup.
- Content scripts: `["content/form_detector.js", "content/autofill.js"]` on `["http://*/*", "https://*/*"]`, `all_frames: true`, `run_at: "document_idle"`.

#### [NEW] `extension/background/service_worker.js`
- Manages persistent `chrome.runtime.connectNative("com.localvault.host")` port with request/response correlation IDs and graceful reconnect (vault stays locked on reconnect — fail-closed).
- Tracks tab badge count (number of matching credentials for active tab's origin) and lock/unlock icon state.
- Runs 1-minute `chrome.alarms` heartbeat to enforce auto-lock even if popup is closed.
- Maintains a short-lived in-memory **multi-step login buffer** (`Map<tabId, {origin, username, timestamp}>`, TTL 5 min) so 2-step logins (Google/Microsoft/Okta) capture both username and password on step 2.
- Coordinates clipboard copy & 30-second auto-clear via `extension/offscreen/offscreen.html` (clears clipboard only if it still contains the copied secret, preventing clobbering something else the user copied).
- Enforces origin verification: always reads `sender.frameId` / `sender.url` from Chrome's trusted `MessageSender` object rather than trusting any URL self-reported by a web page's content script!

#### [NEW] `extension/content/form_detector.js`
Comprehensive, framework-agnostic form recognition engine:
- **DOM & Shadow DOM traversal**: Recursively walks `document` and open `shadowRoot` trees to find inputs inside web components.
- **Visibility & Anti-Phishing filtering**: Ignores `type="hidden"`, `disabled`, `readOnly`, `display: none`, `visibility: hidden`, `opacity: 0`, zero-dimension bounding rects, or off-screen honeypots.
- **Field Classification Scoring**:
  - **Password fields**: `type="password"` (or password-toggle fields with `data-lv-password` / `autocomplete="current-password" | "new-password"`). Distinguishes `current-password` vs `new-password` / confirm-password via `autocomplete`, `name`/`id`/`aria-label`/`placeholder`, and count of visible password inputs in the same logical group.
  - **Username / Email fields**: Preceding visible `email`, `text`, or `tel` input in the same `<form>` or closest shared container (`div`/`section`/`main` for form-less React/Vue SPAs), scored by `autocomplete="username"|"email"`, `type="email"`, `name`/`id`/`placeholder`/`label`/`aria-label` matching login keywords (`user`, `email`, `login`, `account`, `phone`, `identifier`), and excluding search boxes (`type="search"`, `role="search"`, `name*="search"`, `name*="query"`).
  - **Multi-step detection**: Recognizes standalone email/username login forms (no password field yet, paired with "Next"/"Continue"/"Sign in" button) and standalone password-only step-2 forms.
  - **OTP / 2FA fields**: Recognizes `autocomplete="one-time-code"`, `inputmode="numeric"` with `maxlength` 6–8, or `name`/`id` matching `otp|totp|2fa|mfa|token|code`.
- **Dynamic SPA Tracking**: Debounced `MutationObserver` + SPA history navigation hooks (`popstate`) to detect login modals and route transitions automatically.

#### [NEW] `extension/content/autofill.js`
- **Framework-Safe Value Injection**:
  - Sets value via `Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, value)` so React/Vue/Angular/Svelte synthetic state updates reliably.
  - Dispatches `focus`, `keydown`, `input` (`InputEvent`), `change`, `keyup`, and `blur` events with `{ bubbles: true, composed: true }`.
- **Closed Shadow DOM Inline Field Icon & Picker**:
  - Positions a subtle LocalVault icon inside the right edge of recognized login/password/OTP fields (repositioned on scroll/resize).
  - Clicking the icon opens a **closed Shadow DOM** dropdown listing matching vault accounts (titles & usernames only — no plaintext passwords in DOM), or "Unlock LocalVault" if locked, or "Generate Strong Password" on signup/`new-password` fields.
  - Selecting an account requests `get_credential_for_fill` from the service worker (verified against `sender.url`) and fills username + password (or TOTP code on OTP field).
- **Save / Update Credential Capture & Banner**:
  - Listens for form `submit`, login button clicks, and `Enter` keypress on password inputs (plus captures step-1 username for multi-step flows).
  - Shows a sleek, non-intrusive closed Shadow DOM banner in the top-right corner ("Save login for example.com?" / "Update password for alice@example.com?") with **Save**, **Update**, **Never for this site**, and **Dismiss** buttons.

#### [NEW] `extension/popup/` (`popup.html`, `popup.css`, `popup.js`)
Modern, dark-themed, responsive extension popup (380px × 560px) using only local CSS & inline SVGs:
1. **First-Run Setup View**: Create master password with live strength meter & confirmation.
2. **Unlock View**: Master password input (Enter to unlock), clear error feedback, native host connection status indicator.
3. **Vault View (Main)**:
   - **Current Site** section at top: matched credentials with one-click **Fill**, **Copy Username**, **Copy Password** (with 30s auto-clear toast), and live **TOTP code** + countdown timer bar if configured.
   - **Search bar** filtering all vault entries by title, URL, username, or tags.
   - **Add / Edit Entry Modal**: Title, URLs (pre-filled with active tab URL), Username, Password (with reveal toggle + inline generate button), TOTP Secret (`Base32` or `otpauth://`), Notes, Tags, Favorite, and collapsible Password History.
4. **Generator View**: Random password & Diceware passphrase tabs, sliders/toggles, entropy bits badge, regenerate & copy buttons.
5. **Settings & Backup View**: Auto-lock minutes, clipboard clear seconds, Change Master Password, Import CSV (Chrome / Bitwarden file picker), Export Encrypted `.lvault` Backup, Restore Encrypted Backup, Manage "Never Save" sites, and immediate **Lock Now** button.

#### [NEW] `extension/offscreen/offscreen.html` & `extension/offscreen/offscreen.js`
- Handles reliable clipboard writing and timed clearing (`setTimeout` coordinated with service worker) even after the popup closes.

#### [NEW] `extension/icons/`
- Locally generated PNG icons (`icon16.png`, `icon32.png`, `icon48.png`, `icon128.png`) plus locked-state variants (generated offline with Python standard library `zlib`/`struct` — zero external downloads!).

---

### Component 5: Installer & Documentation (`scripts/`, `README.md`)

#### [NEW] `scripts/install.sh`
- Generates a local RSA-2048 keypair offline via `openssl` (kept outside git / ignored) or uses `--extension-id <ID>` if provided, derives Chrome's deterministic 32-char extension ID (`a`–`p` encoding of first 16 bytes of SHA-256 of SubjectPublicKeyInfo DER), injects `"key"` into `extension/manifest.json`.
- Writes `~/.config/google-chrome/NativeMessagingHosts/com.localvault.host.json` (and Chromium path if present) pointing to `<repo>/native_host/host.py` with `allowed_origins: ["chrome-extension://<ID>/"]`.
- Sets executable permissions on `native_host/host.py` and `cli/local_vault_cli.py`, symlinks `~/.local/bin/local-vault`, creates `~/.local/share/local-vault` (`0700`).
- Prints clear 3-step Chrome instructions (`chrome://extensions` -> Enable Developer Mode -> Load Unpacked `<repo>/extension`).

#### [NEW] `scripts/uninstall.sh`
- Removes the Native Messaging host manifest(s) and CLI symlink while **preserving** `~/.local/share/local-vault/vault.enc` by default (explicit `--purge-vault` flag required to delete vault data).

#### [NEW] `README.md`
- Architecture & security model overview, installation guide, Chrome extension loading guide, CLI usage examples, backup/recovery advice, and security audit checklist.

---

## Verification Plan

### Automated Tests (100% Offline)

We will build and run a comprehensive test suite covering cryptography, storage, protocol, static zero-network auditing, and JS form-recognition heuristics:

1. **Python unit, integration, & security audit suite**:
   ```bash
   python3 -m unittest discover -s tests -v
   ```
   Covers:
   - `tests/test_crypto.py`: scrypt + AES-256-GCM roundtrip, wrong master password rejection, single-bit tamper detection on header/salt/wrapped-DEK/nonce/ciphertext, master password rotation, memory zeroing helper, `0600` file permissions & atomic replacement.
   - `tests/test_vault.py`: CRUD, password history cap, rolling backups, eTLD+1 matching (`accounts.google.com` <-> `google.com`, `.co.uk` multi-label TLDs), anti-phishing negative tests (`evil-google.com`, `google.com.evil.com`), HTTPS->HTTP downgrade flagging.
   - `tests/test_totp.py`: Official RFC 6238 SHA1/SHA256/SHA512 test vectors + `otpauth://` URI parsing.
   - `tests/test_generator.py`: Character-class guarantees, length bounds, passphrase word count, entropy calculations.
   - `tests/test_importer.py`: Chrome CSV & Bitwarden CSV parsing, deduplication, encrypted backup/restore roundtrip.
   - `tests/test_native_host.py`: Real subprocess test communicating with `native_host/host.py` over binary 4-byte length-prefixed stdin/stdout pipes: init -> unlock -> add -> match_origin (verifying passwords are NOT leaked in match list) -> get_credential_for_fill (verifying cross-origin denial!) -> lock -> access denied -> auto-lock timeout enforcement.
   - `tests/test_security_static.py`: Scans all `.py` and `.js`/`.html`/`.json` files asserting:
     - Zero Python network module imports (`socket`, `urllib`, `http`, `requests`, `ssl`, `ftplib`, `smtplib`).
     - Zero JS network calls (`fetch(`, `XMLHttpRequest`, `WebSocket`, `EventSource`, `navigator.sendBeacon`) or external `http://`/`https://` URLs in extension code/CSS/HTML.
     - `manifest.json` enforces `connect-src 'none'`.

2. **JavaScript extension logic tests (Node.js 18 built-in runner)**:
   ```bash
   node --test tests/test_extension_js.mjs
   ```
   Covers:
   - Offline domain matching parity with Python `vault_core` (subdomains, multi-part TLDs, IP/localhost, phishing domains).
   - Form detection heuristics against simulated DOM trees: standard login form, form-less React SPA `<div>` login, multi-step email-only / password-only screens, signup/change-password (`new-password`), OTP input detection, Shadow DOM input traversal, and ignoring hidden/honeypot/search fields.

3. **Installer dry-run & verification**:
   - Run `scripts/install.sh` and verify `~/.config/google-chrome/NativeMessagingHosts/com.localvault.host.json` is valid JSON, extension ID matches `manifest.json`'s `"key"`, and `local-vault --help` works cleanly.

### Manual Verification (in Google Chrome)

After automated tests pass, we will also provide a local HTML test page (`tests/fixtures/test_pages.html` containing standard login, React-style form-less login, multi-step login, Shadow DOM login, change-password form, and hidden-field phishing trap) for you to verify in Chrome:
1. Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select `<repo>/extension`.
2. Click the LocalVault icon -> create a master password -> confirm `~/.local/share/local-vault/vault.enc` is created with `0600` permissions.
3. Open a few real websites (e.g. GitHub, Gmail, or any login page) and `tests/fixtures/test_pages.html`:
   - Confirm the inline LocalVault icon appears inside username/password fields.
   - Test saving a new login via the save banner, autofilling via inline icon / popup / `Alt+Shift+L`, TOTP code copy, password generation, and auto-lock.
4. Open Chrome DevTools -> **Network** tab on the extension popup and inspect service worker — verify **0 network requests** are ever made.
