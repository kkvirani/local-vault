# LocalVault — New User Guide

Welcome to **LocalVault**, your 100% offline password and 2FA manager for Linux and Google Chrome.
This guide walks you through installing, setting up, and using LocalVault day to day — no security background required.

---

## Table of Contents
1. [How LocalVault Protects Your Passwords](#1-how-localvault-protects-your-passwords)
2. [Prerequisites](#2-prerequisites)
3. [Installation (3 Minutes)](#3-installation-3-minutes)
4. [First-Time Setup: Creating Your Master Password](#4-first-time-setup-creating-your-master-password)
5. [Daily Use: Saving & Autofilling Logins](#5-daily-use-saving--autofilling-logins)
6. [Setting Up & Using 2FA (QR Code Scanning)](#6-setting-up--using-2fa-qr-code-scanning)
7. [Generating Strong Passwords & Passphrases](#7-generating-strong-passwords--passphrases)
8. [Importing Existing Passwords (Chrome / Bitwarden)](#8-importing-existing-passwords-chrome--bitwarden)
9. [Backups, Restoring, & Changing Master Password](#9-backups-restoring--changing-master-password)
10. [Using the Linux Terminal CLI](#10-using-the-linux-terminal-cli)
11. [Verifying Zero Internet Access Yourself](#11-verifying-zero-internet-access-yourself)
12. [Troubleshooting & Uninstalling](#12-troubleshooting--uninstalling)

---

## 1. How LocalVault Protects Your Passwords

- **Everything stays on your computer**: Your encrypted vault is stored locally at:
  ```text
  ~/.local/share/local-vault/vault.enc
  ```
  Only your Linux user account can read or write it (`chmod 0600` inside a `0700` folder).
- **Zero internet access**: LocalVault never connects to any server, cloud, or localhost port. Chrome talks directly to the local Python helper over an isolated operating-system pipe (Chrome Native Messaging).
- **One Master Password**: Your vault is encrypted with **scrypt (128 MiB RAM)** + **AES-256-GCM**. Without your master password, nobody — not even with full access to `vault.enc` — can decrypt your logins.
- **Automatic Locking**: Your vault locks automatically after 15 minutes of inactivity (configurable), when you close Chrome, or the instant you lock your Linux screen.

> **IMPORTANT — Master Password Cannot Be Recovered**
> LocalVault never stores or transmits your master password. If you forget it, there is no "Forgot Password" button and no way to recover the vault. Choose a strong, memorable passphrase (for example, 4–5 unrelated words) and keep a written emergency copy somewhere physically safe.

---

## 2. Prerequisites

Make sure these standard Linux packages are installed:

- **Google Chrome** (or Chromium)
- **Python 3.10+**
- **Python `cryptography` library**
- **OpenSSL** (used once locally during install to generate your extension ID)

Quick check / install on **Ubuntu / Debian**:
```bash
sudo apt update && sudo apt install -y python3 python3-cryptography openssl
```

On **Fedora**:
```bash
sudo dnf install -y python3 python3-cryptography openssl
```

On **Arch Linux**:
```bash
sudo pacman -S python python-cryptography openssl
```

*(Optional for CLI `--copy` support)*: Install `wl-clipboard` (Wayland) or `xclip` (X11). The Chrome extension does **not** need these — browser clipboard copy and 30-second auto-clear work out of the box.

---

## 3. Installation (3 Minutes)

### Step 1: Clone the repository and run the installer
```bash
git clone https://github.com/kkvirani/local-vault.git ~/local-vault
cd ~/local-vault
./scripts/install.sh
```

What `install.sh` does (100% locally):
1. Generates a unique offline RSA keypair in `~/.local/share/local-vault/extension_key.pem` (`0600`) so your Chrome extension gets a permanent, predictable Extension ID on your machine.
2. Registers the Chrome Native Messaging host manifest in `~/.config/google-chrome/NativeMessagingHosts/com.localvault.host.json` (and Chromium if installed).
3. Generates the offline extension icons and links the `local-vault` CLI into `~/.local/bin/local-vault`.

### Step 2: Load the extension in Google Chrome
1. Open Google Chrome and go to `chrome://extensions`
2. Enable **Developer mode** (toggle in the top-right corner).
3. Click **Load unpacked** and select the `~/local-vault/extension` folder.
4. Click the puzzle-piece icon in Chrome's top bar and **pin LocalVault** so it stays visible.

---

## 4. First-Time Setup: Creating Your Master Password

1. Click the **LocalVault** padlock icon in Chrome's toolbar (or press `Alt+Shift+P`).
2. You will see **Create Master Password**.
3. Enter a strong master password (minimum 8 characters — we recommend 14+ characters or a 4–5 word passphrase).
4. Confirm it and click **Create Encrypted Vault**.

That's it! Your encrypted vault is created at `~/.local/share/local-vault/vault.enc` and the toolbar icon turns blue to indicate the vault is unlocked.

---

## 5. Daily Use: Saving & Autofilling Logins

### Saving new logins automatically
- Sign in to any website as you normally do.
- After you submit (even if the website redirects you to a dashboard page!), a **Save login to LocalVault?** banner appears in the top-right corner.
- Click **Save** (or **Update** if you changed a password, or **Never** to stop prompts for that site).
- You can also add logins manually anytime by clicking **`+ Add`** in the LocalVault popup.

### Autofilling logins on websites
LocalVault **never** silently fills passwords on page load (this protects you from invisible phishing fields). Instead, trigger autofill whenever you want in any of 3 ways:
1. **Inline field icon**: Click the small blue LocalVault lock icon inside the username or password box -> select your account (or use `↑`/`↓` + `Enter`).
2. **Keyboard shortcut**: Press **`Alt+Shift+L`** to fill the top matching login for the current site.
3. **Extension popup**: Click the toolbar icon (or `Alt+Shift+P`) -> click **`Fill`** next to the matching login under **This Website**.

> **Tip**: LocalVault automatically matches subdomains safely (e.g. `accounts.google.com` matches `google.com`), while strictly blocking phishing domains like `evil-google.com` or `google.com.evil.net`.

---

## 6. Setting Up & Using 2FA (QR Code Scanning)

LocalVault includes a built-in **offline 2FA authenticator (TOTP)** and a **1Password-style QR code scanner** — no phone app needed.

### Scanning a 2FA QR code during website setup
When a website (GitHub, Google, AWS, Microsoft, Discord, etc.) displays a 2FA QR code:

1. **Option A — 1-Click Auto-Scan (fastest)**:
   - Open the LocalVault popup and click **`Scan QR`** in the top toolbar.
   - LocalVault scans the visible tab **100% offline**, attaches the 2FA secret to your existing login for that site (or pre-fills a new login with the site name & username), and immediately shows the live 6-digit verification code.
   - Click **`Fill`** (or **`Copy`**) to enter the verification code on the website, and click **`Save`** in LocalVault!

2. **Option B — Drag-to-Select Box (1Password style)**:
   - If a page has multiple QR codes or a small QR code that didn't auto-detect, click **`Select Area`** (in the popup or inside the Add/Edit Login modal).
   - Drag a box around the QR code on the webpage.
   - A **"2FA QR Code Scanned!"** card pops up right on the page showing the live 6-digit code, a **Copy Code** button, and an account selector to attach it to an existing or new login.

3. **Option C — From a Saved Image or Manual Key**:
   - Open an entry -> click **`From Image`** to pick a saved QR PNG/JPG screenshot, or paste the site's setup key (Base32 secret or `otpauth://...` URI) into the **2FA TOTP Secret** box.

### Autofilling 2FA codes on future logins
- **Inline icon**: Click the LocalVault icon inside the website's 2FA verification box -> it detects the 2FA field (including split 6-box inputs) and fills **only the live 6-digit code**.
- **Popup**: Matched sites display a live ticking pill (e.g. `482 910 · 18s`) — click the pill to copy, or click **`Fill 2FA`** to inject it straight into the page.

---

## 7. Generating Strong Passwords & Passphrases

- **In the popup**: Open the **Generator** tab to switch between:
  - **Random Password** (8–64 chars, configurable uppercase/lowercase/digits/symbols, optional exclude ambiguous `O/0/l/1`).
  - **Diceware Passphrase** (4–8 words from a bundled offline wordlist, custom separator, capitalization, number).
- **On signup / change-password pages**: Click the inline LocalVault icon inside a "New Password" field and choose **`+ Generate & Fill Strong Password`** — it fills both the New Password and Confirm Password boxes for you!

---

## 8. Importing Existing Passwords (Chrome / Bitwarden)

1. Export your passwords as CSV from Google Chrome (`chrome://password-manager/settings`) or Bitwarden.
2. Open LocalVault popup -> **Settings** tab -> click **Import Chrome / Bitwarden CSV** and select the `.csv` file.
3. LocalVault automatically detects the format, imports logins (including Bitwarden 2FA TOTP secrets and favorites), and skips duplicates.
4. **IMPORTANT**: Immediately delete the unencrypted `.csv` export file from your Downloads folder after importing!

---

## 9. Backups, Restoring, & Changing Master Password

### Automatic rolling backups
Every time you modify your vault, LocalVault automatically saves the previous encrypted version in:
```text
~/.local/share/local-vault/backups/
```
(keeps the 5 most recent backups, all encrypted with mode `0600`).

### Manual encrypted backups (recommended!)
- Open **Settings** -> click **Export Encrypted Backup (`.lvault`)**.
- Store that `.lvault` file on a USB drive or your personal backup drive. Because it is already encrypted with your master password (`scrypt + AES-256-GCM`), it is safe to store offline anywhere.
- To restore on a new machine: **Settings** -> **Restore Encrypted Backup (`.lvault`)** -> enter the master password for that backup.

### Changing your master password
- Open **Settings** -> **Change Master Password** -> enter current password and new password. LocalVault generates a fresh salt and re-encrypts the vault atomically.

---

## 10. Using the Linux Terminal CLI

Ensure `~/.local/bin` is in your `PATH`, then use `local-vault` directly from any terminal:

```bash
local-vault list                       # List all saved logins
local-vault search github              # Filter entries
local-vault get github --copy          # Copy password (auto-clears in 30s)
local-vault get github --show-password # Print password in terminal
local-vault totp github --copy         # Generate & copy live 2FA code
local-vault add                        # Add a new login interactively
local-vault generate --passphrase      # Generate offline diceware passphrase
local-vault import-csv passwords.csv   # Bulk import Chrome/Bitwarden CSV
local-vault backup ~/backup.lvault     # Export encrypted backup
local-vault restore ~/backup.lvault    # Restore encrypted backup
local-vault change-password            # Rotate master password
local-vault verify                     # Verify vault decryption & 0600 permissions
```

---

## 11. Verifying Zero Internet Access Yourself

Don't just trust the docs — you can audit LocalVault in 30 seconds:

1. **In Google Chrome**:
   - Right-click the LocalVault popup -> **Inspect** -> open the **Network** tab -> unlock, search, fill, scan a QR code. You will see **0 network requests**.
   - Check `extension/manifest.json`: `content_security_policy` enforces `connect-src 'none'`.
2. **In the terminal**:
   ```bash
   cd ~/local-vault
   python3 -m unittest tests/test_security_static.py -v
   ```
   This runs an automated AST and regex scan proving zero Python network imports and zero JS network APIs exist anywhere in the codebase.

---

## 12. Troubleshooting & Uninstalling

### "Native Host Not Connected" error in popup
1. Make sure you ran `./scripts/install.sh` from your cloned `local-vault` directory.
2. Verify `python3-cryptography` is installed: `python3 -c "import cryptography; print(cryptography.__version__)"`.
3. In `chrome://extensions`, check that LocalVault's Extension ID matches `allowed_origins` inside `~/.config/google-chrome/NativeMessagingHosts/com.localvault.host.json`.
4. If you moved the `local-vault` folder to a different path, re-run `./scripts/install.sh` and click **Reload** on LocalVault in `chrome://extensions`.

### Using Chromium (Snap) on Ubuntu
`install.sh` automatically registers the manifest for Snap Chromium (`~/snap/chromium/common/chromium/NativeMessagingHosts/`) if present. If Snap confinement blocks launching Python outside `$HOME`, Google Chrome `.deb` is recommended.

### Updating LocalVault after `git pull`
```bash
cd ~/local-vault
git pull
./scripts/install.sh
```
Then click the **Reload** icon on LocalVault in `chrome://extensions`. Your vault at `~/.local/share/local-vault/vault.enc` is never touched during updates.

### Uninstalling
```bash
./scripts/uninstall.sh
```
By default, `uninstall.sh` **preserves** your encrypted vault at `~/.local/share/local-vault/vault.enc`. Pass `--purge-vault` only if you want to permanently delete all local vault data.
