"""Offline RFC 3986 URL parsing and eTLD+1 domain matching (zero network imports)."""

from __future__ import annotations

from dataclasses import dataclass
import re

# Curated offline multi-label public suffixes for accurate eTLD+1 matching.
# Prevents treating "co.uk" or "com.au" as a single shared registrable domain.
MULTI_LABEL_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "nhs.uk", "police.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
        "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp", "gr.jp", "lg.jp",
        "co.in", "net.in", "org.in", "gov.in", "ac.in", "edu.in", "res.in", "nic.in",
        "com.br", "net.br", "org.br", "gov.br", "edu.br",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
        "com.tw", "net.tw", "org.tw", "gov.tw", "edu.tw",
        "com.hk", "net.hk", "org.hk", "gov.hk", "edu.hk",
        "com.sg", "net.sg", "org.sg", "gov.sg", "edu.sg",
        "co.kr", "or.kr", "go.kr", "ac.kr", "ne.kr",
        "com.mx", "org.mx", "gob.mx", "edu.mx",
        "com.ar", "org.ar", "gob.ar", "edu.ar",
        "co.za", "org.za", "gov.za", "ac.za", "net.za",
        "co.il", "org.il", "gov.il", "ac.il",
        "co.id", "or.id", "go.id", "ac.id", "web.id",
        "com.tr", "org.tr", "gov.tr", "edu.tr", "net.tr",
        "com.my", "org.my", "gov.my", "edu.my", "net.my",
        "com.ph", "org.ph", "gov.ph", "edu.ph",
        "com.vn", "org.vn", "gov.vn", "edu.vn",
        "com.pk", "org.pk", "gov.pk", "edu.pk",
        "com.ng", "org.ng", "gov.ng", "edu.ng",
        "com.eg", "org.eg", "gov.eg", "edu.eg",
        "com.sa", "org.sa", "gov.sa", "edu.sa",
        "com.ua", "org.ua", "gov.ua", "edu.ua",
        "com.pl", "net.pl", "org.pl", "gov.pl", "edu.pl",
        "com.es", "org.es", "gob.es", "edu.es",
        "co.th", "or.th", "go.th", "ac.th",
        "github.io", "gitlab.io", "pages.dev", "vercel.app", "netlify.app",
        "herokuapp.com", "appspot.com", "firebaseapp.com", "web.app",
        "cloudfront.net", "amazonaws.com", "azurewebsites.net", "fly.dev",
    }
)

_URL_RE = re.compile(
    r"^(?:(?P<scheme>[a-zA-Z][a-zA-Z0-9+.-]*):)?//"
    r"(?:(?P<userinfo>[^/@?#]*)@)?"
    r"(?P<host>\[[^\]]+\]|[^/:?#]+)"
    r"(?::(?P<port>\d+))?"
    r"(?P<path>/[^?#]*)?"
    r"(?:\?(?P<query>[^#]*))?"
    r"(?:#(?P<fragment>.*))?$"
)

_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(frozen=True)
class ParsedUrl:
    scheme: str
    host: str
    port: int | None
    path: str
    query: str

    @property
    def origin(self) -> str:
        if not self.scheme or not self.host:
            return ""
        default_port = _DEFAULT_PORTS.get(self.scheme)
        if self.port is not None and self.port != default_port:
            return f"{self.scheme}://{self.host}:{self.port}"
        return f"{self.scheme}://{self.host}"


def parse_url(raw: str) -> ParsedUrl | None:
    """Parse an http(s) or bare host URL strictly offline without urllib."""
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None

    # Allow bare host inputs like "github.com" or "localhost:3000" when user adds an entry
    if "://" not in text:
        # Reject non-web schemes like javascript:, data:, mailto:, file:
        if ":" in text.split("/", 1)[0]:
            head, tail = text.split(":", 1)
            if head.lower() in {"javascript", "data", "blob", "about", "chrome", "file", "mailto"}:
                return None
            # Might be host:port (e.g. localhost:8080)
            if not re.match(r"^\d+(?:/|$)", tail):
                return None
        text = "https://" + text

    m = _URL_RE.match(text)
    if not m:
        return None

    scheme = (m.group("scheme") or "").lower()
    host = (m.group("host") or "").lower().rstrip(".")
    if not scheme or not host:
        return None

    port_str = m.group("port")
    port: int | None = None
    if port_str is not None:
        port_val = int(port_str)
        if port_val < 1 or port_val > 65535:
            return None
        port = port_val

    return ParsedUrl(
        scheme=scheme,
        host=host,
        port=port,
        path=m.group("path") or "/",
        query=m.group("query") or "",
    )


def is_supported_web_url(raw: str) -> bool:
    parsed = parse_url(raw)
    return parsed is not None and parsed.scheme in {"http", "https"}


def normalize_origin(raw: str) -> str:
    parsed = parse_url(raw)
    if parsed is None or parsed.scheme not in {"http", "https"}:
        return ""
    return parsed.origin


def _is_ip_or_localhost(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    if host.startswith("[") and host.endswith("]"):
        return True
    if _IPV4_RE.match(host):
        return True
    return False


def get_registrable_domain(host: str) -> str:
    """Return eTLD+1 for a hostname (e.g. accounts.google.com -> google.com)."""
    clean = host.strip().lower().rstrip(".")
    if not clean or _is_ip_or_localhost(clean):
        return clean

    parts = clean.split(".")
    if len(parts) <= 2:
        return clean

    last_two = ".".join(parts[-2:])
    if last_two in MULTI_LABEL_PUBLIC_SUFFIXES:
        if len(parts) >= 3:
            return ".".join(parts[-3:])
        return clean

    return last_two


def match_url_score(saved_url: str, page_url: str) -> tuple[int, bool]:
    """Compute a match score between a saved entry URL and the active page URL.

    Returns (score, http_downgrade_warning):
      - 0: no match (or rejected anti-phishing / unsupported scheme)
      - 100: exact origin match (same scheme, host, effective port)
      - 80: exact host match (different port or scheme downgrade flagged)
      - 60: same registrable eTLD+1 domain (e.g. accounts.google.com <-> google.com)
    """
    saved = parse_url(saved_url)
    page = parse_url(page_url)
    if saved is None or page is None:
        return 0, False
    if saved.scheme not in {"http", "https"} or page.scheme not in {"http", "https"}:
        return 0, False

    http_downgrade = saved.scheme == "https" and page.scheme == "http"

    # Localhost and IP addresses require exact host (+ port if non-default) match
    if _is_ip_or_localhost(saved.host) or _is_ip_or_localhost(page.host):
        if saved.host != page.host:
            return 0, False
        s_port = saved.port or _DEFAULT_PORTS[saved.scheme]
        p_port = page.port or _DEFAULT_PORTS[page.scheme]
        if s_port != p_port:
            return 0, False
        return (100 if not http_downgrade else 70), http_downgrade

    if saved.origin == page.origin:
        return 100, False

    if saved.host == page.host:
        return (85 if not http_downgrade else 65), http_downgrade

    saved_reg = get_registrable_domain(saved.host)
    page_reg = get_registrable_domain(page.host)
    if saved_reg and saved_reg == page_reg:
        # Ensure public suffix itself wasn't saved (e.g. "co.uk" or "github.io")
        if saved_reg in MULTI_LABEL_PUBLIC_SUFFIXES or "." not in saved_reg:
            return 0, False
        return (60 if not http_downgrade else 40), http_downgrade

    return 0, False
