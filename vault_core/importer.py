"""Offline CSV importers (Google Chrome & Bitwarden) and vault bulk import."""

from __future__ import annotations

import csv
import io

from .domain import get_registrable_domain, parse_url
from .vault import VaultSession


def detect_csv_format(csv_text: str) -> str:
    """Detect whether CSV text is Bitwarden or Chrome password export format."""
    stream = io.StringIO(csv_text.lstrip("\ufeff"))
    reader = csv.reader(stream)
    try:
        headers = [h.strip().lower() for h in next(reader)]
    except StopIteration:
        return "unknown"

    header_set = set(headers)
    if {"login_uri", "login_username", "login_password"}.issubset(header_set):
        return "bitwarden"
    if {"url", "username", "password"}.issubset(header_set):
        return "chrome"
    return "unknown"


def import_chrome_csv(csv_text: str) -> list[dict]:
    """Parse Google Chrome password CSV (name,url,username,password,note)."""
    stream = io.StringIO(csv_text.lstrip("\ufeff"))
    reader = csv.DictReader(stream)
    entries: list[dict] = []
    for row in reader:
        norm = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        url = norm.get("url", "")
        username = norm.get("username", "")
        password = norm.get("password", "")
        if not (url or username or password):
            continue
        title = norm.get("name", "")
        if not title and url:
            parsed = parse_url(url)
            title = parsed.host if parsed else url
        entries.append(
            {
                "title": title or "Imported Login",
                "urls": [url] if url else [],
                "username": username,
                "password": password,
                "notes": norm.get("note", "") or norm.get("notes", ""),
                "totp_secret": "",
                "tags": ["imported-chrome"],
                "favorite": False,
            }
        )
    return entries


def import_bitwarden_csv(csv_text: str) -> list[dict]:
    """Parse Bitwarden password CSV export."""
    stream = io.StringIO(csv_text.lstrip("\ufeff"))
    reader = csv.DictReader(stream)
    entries: list[dict] = []
    for row in reader:
        norm = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        item_type = norm.get("type", "login").lower()
        if item_type and item_type != "login":
            continue
        raw_uri = norm.get("login_uri", "")
        urls = [u.strip() for u in raw_uri.split(",") if u.strip()]
        username = norm.get("login_username", "")
        password = norm.get("login_password", "")
        if not (urls or username or password):
            continue
        folder = norm.get("folder", "")
        tags = ["imported-bitwarden"]
        if folder:
            tags.append(folder)
        entries.append(
            {
                "title": norm.get("name", "") or (urls[0] if urls else "Imported Login"),
                "urls": urls,
                "username": username,
                "password": password,
                "totp_secret": norm.get("login_totp", ""),
                "notes": norm.get("notes", ""),
                "tags": tags,
                "favorite": norm.get("favorite", "").lower() in {"1", "true", "yes"},
            }
        )
    return entries


def _dedupe_key(entry: dict) -> tuple[str, str, str]:
    urls = entry.get("urls", [])
    domain = ""
    if urls:
        parsed = parse_url(urls[0])
        if parsed:
            domain = get_registrable_domain(parsed.host)
        else:
            domain = urls[0].lower()
    return (
        domain,
        entry.get("username", "").strip().lower(),
        entry.get("password", ""),
    )


def import_csv_auto(session: VaultSession, csv_text: str) -> dict:
    """Auto-detect Chrome or Bitwarden CSV and merge deduplicated entries into vault."""
    fmt = detect_csv_format(csv_text)
    if fmt == "chrome":
        parsed_entries = import_chrome_csv(csv_text)
    elif fmt == "bitwarden":
        parsed_entries = import_bitwarden_csv(csv_text)
    else:
        raise ValueError(
            "Unrecognized CSV format. Expected Chrome (url,username,password) "
            "or Bitwarden (login_uri,login_username,login_password) headers."
        )

    existing = session.list_entries(include_secrets=True)
    seen = {_dedupe_key(e) for e in existing}

    to_add: list[dict] = []
    skipped = 0
    for item in parsed_entries:
        key = _dedupe_key(item)
        if key in seen:
            skipped += 1
            continue
        to_add.append(item)
        seen.add(key)

    session.save_entries_bulk(to_add)
    added = len(to_add)

    return {
        "format": fmt,
        "total_parsed": len(parsed_entries),
        "added": added,
        "skipped_duplicates": skipped,
    }
