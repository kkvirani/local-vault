#!/usr/bin/env python3
"""LocalVault Linux CLI — 100% offline terminal companion for your encrypted vault."""

from __future__ import annotations

import argparse
import getpass
import os
from pathlib import Path
import shutil
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vault_core import (  # noqa: E402
    DEFAULT_VAULT_PATH,
    InvalidMasterPasswordError,
    TotpError,
    VaultCryptoError,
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


def _prompt_master(prompt: str = "Master password: ") -> str:
    return getpass.getpass(prompt)


def _copy_with_autoclear(secret: str, clear_seconds: int = 30) -> bool:
    """Copy secret using wl-copy/xclip/xsel if installed and schedule background clear."""
    tool = None
    copy_cmd = None
    read_cmd = None
    clear_cmd = None

    if shutil.which("wl-copy") and shutil.which("wl-paste") and os.environ.get("WAYLAND_DISPLAY"):
        tool = "wl-copy"
        copy_cmd = ["wl-copy"]
        read_cmd = ["wl-paste", "--no-newline"]
        clear_cmd = ["wl-copy", "--clear"]
    elif shutil.which("xclip"):
        tool = "xclip"
        copy_cmd = ["xclip", "-selection", "clipboard"]
        read_cmd = ["xclip", "-selection", "clipboard", "-o"]
        clear_cmd = ["xclip", "-selection", "clipboard", "-i"]
    elif shutil.which("xsel"):
        tool = "xsel"
        copy_cmd = ["xsel", "--clipboard", "--input"]
        read_cmd = ["xsel", "--clipboard", "--output"]
        clear_cmd = ["xsel", "--clipboard", "--clear"]

    if not tool or not copy_cmd:
        return False

    subprocess.run(copy_cmd, input=secret.encode("utf-8"), check=True)

    # Spawn a detached cleaner that clears clipboard after clear_seconds if unchanged
    cleaner = (
        "import subprocess, time, sys\n"
        f"time.sleep({int(clear_seconds)})\n"
        f"expected = sys.stdin.read()\n"
        f"res = subprocess.run({read_cmd!r}, capture_output=True, text=True)\n"
        "if res.returncode == 0 and res.stdout == expected:\n"
        f"    subprocess.run({clear_cmd!r}, input=b'', stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", cleaner],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    if proc.stdin:
        proc.stdin.write(secret.encode("utf-8"))
        proc.stdin.close()
    return True


def _unlock_session(vault_path: Path | None) -> VaultSession:
    session = VaultSession(VaultStorage(vault_path))
    if not session.is_initialized:
        print(f"No vault found at {session.storage.vault_path}. Run 'local-vault init' first.", file=sys.stderr)
        raise SystemExit(1)
    pw = _prompt_master()
    try:
        session.unlock(pw)
    except InvalidMasterPasswordError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1)
    except VaultCryptoError as exc:
        print(f"Vault verification failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
    return session


def cmd_init(args: argparse.Namespace) -> int:
    session = VaultSession(VaultStorage(args.vault))
    if session.is_initialized and not args.force:
        print(f"Vault already exists at {session.storage.vault_path}. Use --force to overwrite.", file=sys.stderr)
        return 1
    pw1 = _prompt_master("Create master password (min 8 chars): ")
    if len(pw1) < 8:
        print("Error: Master password must be at least 8 characters.", file=sys.stderr)
        return 1
    pw2 = _prompt_master("Confirm master password: ")
    if pw1 != pw2:
        print("Error: Passwords do not match.", file=sys.stderr)
        return 1
    bits = estimate_entropy_bits(pw1)
    session.initialize(pw1, overwrite=args.force)
    session.lock()
    print(f"Initialized encrypted vault at {session.storage.vault_path} (mode 0600).")
    print(f"Estimated master password strength: {strength_label(bits)} ({bits} bits)")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    session = _unlock_session(args.vault)
    try:
        entries = session.list_entries(query=args.query or "")
        if not entries:
            print("No entries found.")
            return 0
        for e in entries:
            star = "*" if e["favorite"] else " "
            totp_tag = " [2FA]" if e["has_totp"] else ""
            url = e["urls"][0] if e["urls"] else ""
            print(f"{star} {e['id'][:8]}  {e['title']}{totp_tag}  ({e['username']})  {url}")
        return 0
    finally:
        session.lock()


def _find_entry(session: VaultSession, selector: str) -> dict:
    # Exact ID or prefix match first
    all_entries = session.list_entries(include_secrets=True)
    for e in all_entries:
        if e["id"] == selector or e["id"].startswith(selector):
            return e
    matches = session.list_entries(query=selector, include_secrets=True)
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        print(f"Multiple entries match '{selector}':", file=sys.stderr)
        for m in matches:
            print(f"  {m['id'][:8]}  {m['title']} ({m['username']})", file=sys.stderr)
        raise SystemExit(1)
    print(f"No entry matching '{selector}'.", file=sys.stderr)
    raise SystemExit(1)


def cmd_get(args: argparse.Namespace) -> int:
    session = _unlock_session(args.vault)
    try:
        entry = _find_entry(session, args.selector)
        print(f"Title:    {entry['title']}")
        print(f"ID:       {entry['id']}")
        print(f"URLs:     {', '.join(entry.get('urls', []))}")
        print(f"Username: {entry['username']}")
        if args.show_password:
            print(f"Password: {entry['password']}")
        else:
            print("Password: ******** (pass --show-password or --copy)")
        if entry.get("totp_secret"):
            try:
                t = generate_totp(entry["totp_secret"])
                print(f"TOTP:     {t['code']} ({t['remaining_seconds']}s remaining)")
            except TotpError as exc:
                print(f"TOTP:     invalid ({exc})")
        if entry.get("notes"):
            print(f"Notes:    {entry['notes']}")
        if args.copy:
            secs = session.get_settings().get("clipboard_clear_seconds", 30)
            if _copy_with_autoclear(entry["password"], clear_seconds=secs):
                print(f"Password copied to clipboard (auto-clears in {secs}s).")
            else:
                print("Clipboard tool (wl-copy/xclip/xsel) not found; use --show-password.", file=sys.stderr)
        return 0
    finally:
        session.lock()


def cmd_add(args: argparse.Namespace) -> int:
    session = _unlock_session(args.vault)
    try:
        title = args.title or input("Title: ").strip()
        url = args.url or input("URL (e.g. https://github.com): ").strip()
        username = args.username or input("Username/Email: ").strip()
        if args.generate:
            password = generate_password(length=args.length)
            print(f"Generated strong password ({estimate_entropy_bits(password)} bits).")
        else:
            password = getpass.getpass("Password (leave empty to generate): ")
            if not password:
                password = generate_password(length=args.length)
                print(f"Generated strong password ({estimate_entropy_bits(password)} bits).")
        totp = args.totp or input("TOTP secret / otpauth URI (optional): ").strip()
        notes = args.notes or input("Notes (optional): ").strip()
        saved = session.save_entry(
            {
                "title": title,
                "urls": [url] if url else [],
                "username": username,
                "password": password,
                "totp_secret": totp,
                "notes": notes,
            }
        )
        print(f"Saved entry '{saved['title']}' (ID: {saved['id'][:8]}).")
        return 0
    finally:
        session.lock()


def cmd_delete(args: argparse.Namespace) -> int:
    session = _unlock_session(args.vault)
    try:
        entry = _find_entry(session, args.selector)
        confirm = input(f"Delete '{entry['title']}' ({entry['username']})? [y/N]: ").strip().lower()
        if confirm != "y":
            print("Cancelled.")
            return 0
        session.delete_entry(entry["id"])
        print("Deleted.")
        return 0
    finally:
        session.lock()


def cmd_totp(args: argparse.Namespace) -> int:
    session = _unlock_session(args.vault)
    try:
        entry = _find_entry(session, args.selector)
        if not entry.get("totp_secret"):
            print("This entry has no TOTP secret configured.", file=sys.stderr)
            return 1
        t = generate_totp(entry["totp_secret"])
        print(f"{t['code']}  (valid for {t['remaining_seconds']}s)")
        if args.copy:
            if _copy_with_autoclear(str(t["code"]), clear_seconds=30):
                print("TOTP code copied to clipboard.")
        return 0
    finally:
        session.lock()


def cmd_generate(args: argparse.Namespace) -> int:
    if args.passphrase:
        pw = generate_passphrase(words=args.words)
    else:
        pw = generate_password(
            length=args.length,
            symbols=not args.no_symbols,
            exclude_ambiguous=args.no_ambiguous,
        )
    bits = estimate_entropy_bits(pw)
    print(pw)
    print(f"Strength: {strength_label(bits)} ({bits} bits)", file=sys.stderr)
    if args.copy:
        _copy_with_autoclear(pw, clear_seconds=30)
    return 0


def cmd_import_csv(args: argparse.Namespace) -> int:
    csv_path = Path(args.file)
    if not csv_path.is_file():
        print(f"File not found: {csv_path}", file=sys.stderr)
        return 1
    session = _unlock_session(args.vault)
    try:
        summary = import_csv_auto(session, csv_path.read_text(encoding="utf-8"))
        print(
            f"Imported ({summary['format']}): {summary['added']} added, "
            f"{summary['skipped_duplicates']} duplicates skipped."
        )
        return 0
    finally:
        session.lock()


def cmd_backup(args: argparse.Namespace) -> int:
    session = _unlock_session(args.vault)
    try:
        blob = session.export_encrypted_blob()
        dest = Path(args.dest)
        dest.write_bytes(blob)
        os.chmod(dest, 0o600)
        print(f"Wrote encrypted backup ({len(blob)} bytes, mode 0600) to {dest}")
        return 0
    finally:
        session.lock()


def cmd_restore(args: argparse.Namespace) -> int:
    src = Path(args.src)
    if not src.is_file():
        print(f"Backup file not found: {src}", file=sys.stderr)
        return 1
    session = VaultSession(VaultStorage(args.vault))
    pw = _prompt_master("Master password for backup archive: ")
    try:
        status = session.restore_encrypted_blob(src.read_bytes(), pw)
        print(f"Restored vault ({status['entry_count']} entries) to {session.storage.vault_path}.")
        return 0
    except VaultCryptoError as exc:
        print(f"Restore failed: {exc}", file=sys.stderr)
        return 1
    finally:
        session.lock()


def cmd_change_password(args: argparse.Namespace) -> int:
    session = VaultSession(VaultStorage(args.vault))
    cur = _prompt_master("Current master password: ")
    try:
        session.unlock(cur)
    except VaultCryptoError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    try:
        new1 = _prompt_master("New master password (min 8 chars): ")
        new2 = _prompt_master("Confirm new master password: ")
        if new1 != new2:
            print("Error: Passwords do not match.", file=sys.stderr)
            return 1
        session.change_master_password(cur, new1)
        print("Master password updated and vault re-encrypted successfully.")
        return 0
    finally:
        session.lock()


def cmd_verify(args: argparse.Namespace) -> int:
    session = _unlock_session(args.vault)
    try:
        st = session.status()
        mode = oct(session.storage.vault_path.stat().st_mode & 0o777)
        print(f"OK — Vault decrypted and authenticated cleanly.")
        print(f"Path:        {st['vault_path']} (mode {mode})")
        print(f"Entries:     {st['entry_count']}")
        print(f"Auto-lock:   {st['auto_lock_minutes']} min")
        return 0
    finally:
        session.lock()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="local-vault",
        description="LocalVault — 100% offline encrypted password manager CLI",
    )
    p.add_argument(
        "--vault",
        type=Path,
        default=DEFAULT_VAULT_PATH,
        help=f"Path to encrypted vault file (default: {DEFAULT_VAULT_PATH})",
    )
    sub = p.add_subparsers(dest="command", required=True)

    s_init = sub.add_parser("init", help="Create a new encrypted vault")
    s_init.add_argument("--force", action="store_true", help="Overwrite existing vault")
    s_init.set_defaults(func=cmd_init)

    s_list = sub.add_parser("list", help="List vault entries")
    s_list.add_argument("query", nargs="?", default="", help="Optional filter query")
    s_list.set_defaults(func=cmd_list)

    s_search = sub.add_parser("search", help="Search vault entries")
    s_search.add_argument("query", help="Search query")
    s_search.set_defaults(func=cmd_list)

    s_get = sub.add_parser("get", help="Show an entry by ID prefix or search term")
    s_get.add_argument("selector", help="Entry ID prefix, title, or domain")
    s_get.add_argument("--show-password", action="store_true", help="Print password in terminal")
    s_get.add_argument("--copy", action="store_true", help="Copy password to clipboard (30s auto-clear)")
    s_get.set_defaults(func=cmd_get)

    s_add = sub.add_parser("add", help="Add a new login entry")
    s_add.add_argument("--title")
    s_add.add_argument("--url")
    s_add.add_argument("--username")
    s_add.add_argument("--totp")
    s_add.add_argument("--notes")
    s_add.add_argument("--generate", action="store_true", help="Auto-generate strong password")
    s_add.add_argument("--length", type=int, default=20)
    s_add.set_defaults(func=cmd_add)

    s_del = sub.add_parser("delete", help="Delete an entry")
    s_del.add_argument("selector", help="Entry ID prefix, title, or domain")
    s_del.set_defaults(func=cmd_delete)

    s_totp = sub.add_parser("totp", help="Generate current 2FA TOTP code for an entry")
    s_totp.add_argument("selector", help="Entry ID prefix, title, or domain")
    s_totp.add_argument("--copy", action="store_true", help="Copy code to clipboard")
    s_totp.set_defaults(func=cmd_totp)

    s_gen = sub.add_parser("generate", help="Generate a strong password or passphrase")
    s_gen.add_argument("--passphrase", action="store_true", help="Generate diceware passphrase")
    s_gen.add_argument("--length", type=int, default=20, help="Password length")
    s_gen.add_argument("--words", type=int, default=5, help="Passphrase word count")
    s_gen.add_argument("--no-symbols", action="store_true")
    s_gen.add_argument("--no-ambiguous", action="store_true")
    s_gen.add_argument("--copy", action="store_true")
    s_gen.set_defaults(func=cmd_generate)

    s_imp = sub.add_parser("import-csv", help="Import Chrome or Bitwarden CSV passwords")
    s_imp.add_argument("file", help="Path to CSV export")
    s_imp.set_defaults(func=cmd_import_csv)

    s_bak = sub.add_parser("backup", help="Export encrypted .lvault backup")
    s_bak.add_argument("dest", help="Destination file path")
    s_bak.set_defaults(func=cmd_backup)

    s_res = sub.add_parser("restore", help="Verify and restore an encrypted .lvault backup")
    s_res.add_argument("src", help="Source backup file path")
    s_res.set_defaults(func=cmd_restore)

    s_chg = sub.add_parser("change-password", help="Change vault master password")
    s_chg.set_defaults(func=cmd_change_password)

    s_ver = sub.add_parser("verify", help="Verify vault integrity and permissions")
    s_ver.set_defaults(func=cmd_verify)

    return p


def main(argv: list[str] | None = None) -> int:
    harden_process_memory()
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
