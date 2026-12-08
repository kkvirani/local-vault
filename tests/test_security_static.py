"""Static security audit verifying 100% offline / zero-network guarantees."""

from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_PY_MODULES = {
    "socket",
    "ssl",
    "http",
    "urllib",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "poplib",
    "imaplib",
    "telnetlib",
    "xmlrpc",
    "websocket",
    "websockets",
}

FORBIDDEN_JS_PATTERNS = [
    re.compile(r"\bfetch\s*\("),
    re.compile(r"\bXMLHttpRequest\b"),
    re.compile(r"\bWebSocket\b"),
    re.compile(r"\bEventSource\b"),
    re.compile(r"\bsendBeacon\b"),
]

URL_RE = re.compile(r"https?://[a-zA-Z0-9][^\s\"'<>`]*", re.IGNORECASE)
ALLOWED_PLACEHOLDER_URLS = {"https://github.com"}


class TestStaticZeroNetworkSecurity(unittest.TestCase):
    def test_zero_python_network_imports(self):
        py_dirs = ["vault_core", "native_host", "cli", "scripts"]
        checked = 0
        for rel in py_dirs:
            for path in (REPO_ROOT / rel).rglob("*.py"):
                checked += 1
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            root_mod = alias.name.split(".")[0]
                            self.assertNotIn(
                                root_mod,
                                FORBIDDEN_PY_MODULES,
                                f"Forbidden network import '{alias.name}' in {path}",
                            )
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        root_mod = node.module.split(".")[0]
                        self.assertNotIn(
                            root_mod,
                            FORBIDDEN_PY_MODULES,
                            f"Forbidden network import 'from {node.module}' in {path}",
                        )
        self.assertGreaterEqual(checked, 8)

    def test_zero_extension_network_calls(self):
        ext_dir = REPO_ROOT / "extension"
        checked = 0
        for path in ext_dir.rglob("*"):
            if path.suffix not in {".js", ".html", ".css"}:
                continue
            checked += 1
            text = path.read_text(encoding="utf-8")
            for pat in FORBIDDEN_JS_PATTERNS:
                self.assertIsNone(
                    pat.search(text),
                    f"Forbidden network pattern {pat.pattern!r} matched in {path}",
                )
            for found_url in URL_RE.findall(text):
                self.assertIn(
                    found_url,
                    ALLOWED_PLACEHOLDER_URLS,
                    f"Unexpected external URL {found_url!r} in {path}",
                )
        self.assertGreaterEqual(checked, 8)

    def test_manifest_enforces_connect_src_none(self):
        manifest = json.loads((REPO_ROOT / "extension" / "manifest.json").read_text(encoding="utf-8"))
        csp = manifest.get("content_security_policy", {}).get("extension_pages", "")
        self.assertIn("connect-src 'none'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertIn("object-src 'none'", csp)


if __name__ == "__main__":
    unittest.main()
