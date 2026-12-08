# LocalVault — 100% Offline Password Manager & 2FA Chrome Extension (Linux)

**LocalVault** is a local-only, auditable password and 2FA manager for Linux paired with a Manifest V3 Google Chrome extension and a companion terminal CLI. Your vault lives as a single strongly encrypted file on your own machine (`~/.local/share/local-vault/vault.enc`), protected by **one master password**, with **zero internet access** and **zero third-party runtime downloads**.

> **New to LocalVault?** Start with the step-by-step **[User Guide](USER_GUIDE.md)**.

---

## Key Features

- **100% Offline & Zero Network Exposure**
  - Extension Content Security Policy strictly enforces `connect-src 'none'`.
  - Communicates strictly over Chrome Native Messaging stdin/stdout pipes (no open TCP/UDP ports, no localhost web servers, no Python network imports, no external fonts or CDNs).
- **Strong Single-Master-Password Cryptography**
  - **KDF**: `scrypt` (`N = 131072`, `r = 8`, `p = 1`, ~128 MiB memory hardness) with a unique 32-byte random salt.
  - **Encryption**: AES-256-GCM envelope encryption (KEK wraps a random 256-bit DEK; DEK encrypts the compressed vault JSON with full header AAD authentication).
  - **Linux Memory Hardening**: `RLIMIT_CORE=0`, `prctl(PR_SET_DUMPABLE, 0)` (blocks core dumps & non-root `ptrace`), and in-place RAM zeroing (`ctypes.memset`) on lock/exit.
  - **Atomic Persistence**: `0600` vault file inside `0700` directory with atomic temp + `fsync` + `os.replace` writes and 5 automatic rolling encrypted backups.
- **Broad Automatic Website Recognition & Anti-Phishing**
  - Recognizes standard `<form>` logins, form-less React/Vue/Angular SPAs, multi-step logins, open Shadow DOM web components, signup/change-password forms, and single-box or split 6-box 2FA/OTP fields.
  - Field-aware explicit autofill via closed Shadow DOM inline icon, popup, or keyboard shortcut (`Alt+Shift+L`).
  - Post-navigation Save/Update banner survives login redirects across the same registrable domain.
  - eTLD+1 domain matching blocks phishing lookalikes (`evil-google.com`, `google.com.evil.net`), ignores hidden honeypot inputs, and flags HTTPS-to-HTTP downgrades.
- **Built-In Offline 2FA (TOTP) + 1Password-Style QR Scanner**
  - RFC 6238 TOTP generator (`SHA1`/`SHA256`/`SHA512`) with live ticking countdown pills and 1-click **Fill 2FA**.
  - Pure-JS offline ISO/IEC 18004 QR decoder (Versions 1–20, GF(256) Reed-Solomon error correction, light & dark-mode support) — scan 2FA QR codes directly from any webpage (**1-click Scan QR**, **drag-to-select crosshair**, or **image upload**).
- **Auto-Lock, Generator, Import & CLI**
  - Auto-locks on inactivity (default 15 min), browser close, and **OS screen lock** (`chrome.idle`), plus 30-second clipboard auto-clear.
  - CSPRNG random password & bundled offline diceware passphrase generator.
  - Chrome CSV & Bitwarden CSV importer, encrypted `.lvault` backup/restore, and full Linux CLI (`local-vault`).

---

## Quick Start (3 Minutes)

### Prerequisites (Linux)
- **Google Chrome** (or Chromium)
- **Python 3.10+** with `python3-cryptography` (`sudo apt install python3-cryptography` on Ubuntu/Debian)
- **OpenSSL** (`openssl`, pre-installed on most Linux distros)

### Install & Load in Chrome

```bash
git clone https://github.com/kkvirani/local-vault.git local-vault
cd local-vault
./scripts/install.sh
```

Then in Google Chrome:
1. Open `chrome://extensions`
2. Turn on **Developer mode** (top right)
3. Click **Load unpacked** and select the `local-vault/extension` folder
4. Pin **LocalVault** to your toolbar, click it (or press `Alt+Shift+P`), and create your master password

For full walkthroughs (2FA QR scanning, importing passwords, backups, CLI, and troubleshooting), see **[USER_GUIDE.md](USER_GUIDE.md)**.

---

## Keyboard Shortcuts

| Shortcut | Where | Action |
| --- | --- | --- |
| `Alt+Shift+P` | Anywhere in Chrome | Open LocalVault popup |
| `Alt+Shift+L` | On a webpage | Autofill top matching login (or 2FA code on OTP pages) |
| `/` | Inside popup (unlocked) | Focus search bar |
| `Enter` | Inside popup | Quick-fill top site match (or open single search match) |
| `↑` / `↓` / `Enter` / `Esc` | Inline field dropdown | Navigate & fill credentials |

---

## Running the Offline Test & Security Audit Suite

Zero internet connection or external packages required (uses Python `unittest` and Node.js 18+ `node --test`):

```bash
python3 -m unittest discover -s tests -v
node --test tests/test_extension_js.mjs tests/test_qr_decoder.mjs
```

This verifies:
- `scrypt` 128 MiB + AES-256-GCM encryption, tamper detection, wrong-password rejection, `0600` permissions, and O(1) 2,000-entry domain indexing
- RFC 6238 official TOTP vectors and offline ISO/IEC 18004 QR decoding (including Reed-Solomon error correction and light/dark webpage screenshots)
- End-to-end binary Native Messaging subprocess protocol & cross-origin fill rejection
- Static AST & regex security audit confirming **zero** Python network imports, **zero** JS network calls, and strict `connect-src 'none'` CSP

---

## Project Layout

```text
local-vault/
├── vault_core/          # Pure-Python crypto, atomic storage, domain matcher, TOTP, generator, importer
├── native_host/         # Chrome Native Messaging host (stdin/stdout pipes only, RAM-hardened)
├── cli/                 # Linux terminal companion (local-vault)
├── extension/           # Manifest V3 Chrome extension (offline QR decoder, SPA form detector, popup UI)
├── scripts/             # install.sh, uninstall.sh, offline PNG icon generator
├── tests/               # Offline Python + Node.js unit, subprocess, QR, and static security tests
├── USER_GUIDE.md        # Step-by-step guide for new users
└── IMPLEMENTATION_PLAN.md
```
